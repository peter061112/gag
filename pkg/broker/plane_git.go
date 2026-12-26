package broker

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

const (
	zeroGitOID       = "0000000000000000000000000000000000000000"
	zeroGitOIDSHA1   = zeroGitOID
	zeroGitOIDSHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
)

func isZeroGitOID(oid string) bool {
	return oid == zeroGitOIDSHA1 || oid == zeroGitOIDSHA256
}

// handleGitSmartHTTP enforces Plane 3 — Single-Repo Git Smart-HTTP:
//  1. Rejects path traversal (.., //, %2e%2e, %2f, \) and any repo outside AllowedRepoPath (-> 403).
//  2. Enforces streaming body cap <= 32 MiB (-> 413).
//  3. Explicitly separates git-upload-pack (read-only clone/fetch) vs git-receive-pack
//     (default OFF; when explicitly enabled, inspects pkt-line commands against AllowedPushRefs).
func (b *Broker) handleGitSmartHTTP(w http.ResponseWriter, r *http.Request, cr *compiledRoute) {
	rawPath := rawRequestPath(r)
	if hasPathTraversal(rawPath) {
		b.recordDeny(r.Context(), "git_path_traversal", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusForbidden, "path_traversal_denied")
		return
	}

	forwardPath := computeForwardPath(r.URL.Path, cr)
	if hasPathTraversal(forwardPath) {
		b.recordDeny(r.Context(), "git_path_traversal", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusForbidden, "path_traversal_denied")
		return
	}

	repo := cr.canonicalRepo
	if !strings.HasPrefix(forwardPath, repo+"/") {
		b.recordDeny(r.Context(), "git_repo_not_allowed", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusForbidden, "repo_not_allowed")
		return
	}
	subPath := strings.TrimPrefix(forwardPath, repo)

	switch subPath {
	case "/info/refs":
		b.handleGitInfoRefs(w, r, cr, forwardPath)
	case "/git-upload-pack":
		b.handleGitUploadPack(w, r, cr, forwardPath)
	case "/git-receive-pack":
		b.handleGitReceivePack(w, r, cr, forwardPath)
	default:
		b.recordDeny(r.Context(), "git_endpoint_denied", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusForbidden, "repo_not_allowed")
	}
}

func (b *Broker) handleGitInfoRefs(w http.ResponseWriter, r *http.Request, cr *compiledRoute, forwardPath string) {
	if r.Method != http.MethodGet {
		b.recordDeny(r.Context(), "method_not_allowed", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		w.Header().Set("Allow", "GET")
		writeBrokerError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}

	q := r.URL.Query()
	services := q["service"]
	if len(services) != 1 {
		b.recordDeny(r.Context(), "git_invalid_service", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusForbidden, "git_service_denied")
		return
	}
	switch services[0] {
	case "git-upload-pack":
		b.forwardUpstream(w, r, cr, forwardPath, nil, 0)
	case "git-receive-pack":
		if !cr.rule.AllowReceivePack {
			b.recordDeny(r.Context(), "git_push_denied", cr.rule.Name, r.Method, sanitizeReqTarget(r))
			writeBrokerError(w, http.StatusForbidden, "git_push_denied")
			return
		}
		b.forwardUpstream(w, r, cr, forwardPath, nil, 0)
	default:
		b.recordDeny(r.Context(), "git_invalid_service", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusForbidden, "git_service_denied")
	}
}

func (b *Broker) handleGitUploadPack(w http.ResponseWriter, r *http.Request, cr *compiledRoute, forwardPath string) {
	if r.Method != http.MethodPost {
		b.recordDeny(r.Context(), "method_not_allowed", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		w.Header().Set("Allow", "POST")
		writeBrokerError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	bodyBytes, ok := b.readGitBody(w, r, cr)
	if !ok {
		return
	}
	b.forwardUpstream(w, r, cr, forwardPath, bytes.NewReader(bodyBytes), int64(len(bodyBytes)))
}

func (b *Broker) handleGitReceivePack(w http.ResponseWriter, r *http.Request, cr *compiledRoute, forwardPath string) {
	if r.Method != http.MethodPost {
		b.recordDeny(r.Context(), "method_not_allowed", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		w.Header().Set("Allow", "POST")
		writeBrokerError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if !cr.rule.AllowReceivePack {
		b.recordDeny(r.Context(), "git_push_denied", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusForbidden, "git_push_denied")
		return
	}

	bodyBytes, ok := b.readGitBody(w, r, cr)
	if !ok {
		return
	}

	cmds, err := parseGitReceivePackCommands(bodyBytes)
	if err != nil || len(cmds) == 0 {
		b.recordDeny(r.Context(), "git_invalid_receive_pack", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusForbidden, "git_ref_not_allowed")
		return
	}
	for _, cmd := range cmds {
		if isZeroGitOID(cmd.newOID) && !cr.rule.AllowRefDeletion {
			b.recordDeny(r.Context(), "git_ref_deletion_denied", cr.rule.Name, r.Method, sanitizeReqTarget(r))
			writeBrokerError(w, http.StatusForbidden, "git_ref_not_allowed")
			return
		}
		if !matchesAnyGlob(cmd.refName, cr.allowedPushRefs) {
			b.recordDeny(r.Context(), "git_ref_not_allowed", cr.rule.Name, r.Method, sanitizeReqTarget(r))
			writeBrokerError(w, http.StatusForbidden, "git_ref_not_allowed")
			return
		}
	}

	b.forwardUpstream(w, r, cr, forwardPath, bytes.NewReader(bodyBytes), int64(len(bodyBytes)))
}

func (b *Broker) readGitBody(w http.ResponseWriter, r *http.Request, cr *compiledRoute) ([]byte, bool) {
	limit := cr.maxBodyBytes
	if limit <= 0 || limit > MaxGitBodyBytes {
		limit = MaxGitBodyBytes
	}
	if r.ContentLength > limit {
		b.recordDeny(r.Context(), "payload_too_large", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusRequestEntityTooLarge, "payload_too_large")
		return nil, false
	}
	if r.Body == nil {
		return nil, true
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		b.recordDeny(r.Context(), "body_read_error", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusBadRequest, "invalid_body")
		return nil, false
	}
	if int64(len(data)) > limit {
		b.recordDeny(r.Context(), "payload_too_large", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusRequestEntityTooLarge, "payload_too_large")
		return nil, false
	}
	return data, true
}

type gitRefCommand struct {
	oldOID  string
	newOID  string
	refName string
}

// parseGitReceivePackCommands parses Git Smart-HTTP pkt-line reference update
// commands up to the "0000" flush-pkt delimiter.
func parseGitReceivePackCommands(body []byte) ([]gitRefCommand, error) {
	var cmds []gitRefCommand
	pos := 0
	for pos+4 <= len(body) {
		lenHex := string(body[pos : pos+4])
		if lenHex == "0000" {
			return cmds, nil
		}
		pktLen, err := strconv.ParseInt(lenHex, 16, 32)
		if err != nil || pktLen < 4 || pos+int(pktLen) > len(body) {
			return nil, fmt.Errorf("%w: invalid pkt-line header", ErrGitRefDenied)
		}
		line := body[pos+4 : pos+int(pktLen)]
		pos += int(pktLen)

		// First command may carry "\x00<capabilities>" suffix.
		if nul := bytes.IndexByte(line, 0); nul >= 0 {
			line = line[:nul]
		}
		trimmed := strings.TrimRight(string(line), "\r\n")
		parts := strings.SplitN(trimmed, " ", 3)
		if len(parts) != 3 {
			return nil, fmt.Errorf("%w: malformed receive-pack command", ErrGitRefDenied)
		}
		oldOID, newOID, refName := parts[0], parts[1], strings.TrimSpace(parts[2])
		if !isHexOID(oldOID) || !isHexOID(newOID) || !strings.HasPrefix(refName, "refs/") || strings.Contains(refName, "..") {
			return nil, fmt.Errorf("%w: invalid oid or refname", ErrGitRefDenied)
		}
		cmds = append(cmds, gitRefCommand{
			oldOID:  oldOID,
			newOID:  newOID,
			refName: refName,
		})
	}
	return nil, fmt.Errorf("%w: missing flush-pkt delimiter", ErrGitRefDenied)
}

func isHexOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
