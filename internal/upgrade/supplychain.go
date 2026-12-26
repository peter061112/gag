package upgrade

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const (
	defaultLicense      = "0BSD"
	defaultDescription  = "Fast, single-binary AI coding agent CLI and control-plane server"
	defaultBuildDate    = "1980-01-01T00:00:00Z"
	defaultWorkflowPath = ".github/workflows/release.yml"
	defaultSLSABuildTyp = "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1"
)

var deterministicArchiveTime = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)

// ReleaseArtifact describes one verifiable release artifact (archive or file).
type ReleaseArtifact struct {
	Name   string `json:"name"`
	OS     string `json:"os,omitempty"`
	Arch   string `json:"arch,omitempty"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size,omitempty"`
	URL    string `json:"url,omitempty"`
}

// Dependency describes an upstream software component for SBOM generation.
type Dependency struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl,omitempty"`
	License string `json:"license,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
}

// ReleaseSpec captures deterministic metadata for generating CycloneDX SBOM,
// SPDX SBOM, SLSA v1.0 Provenance, and Homebrew Formula artifacts.
type ReleaseSpec struct {
	Name         string
	Version      string
	Commit       string
	BuildDate    string
	Repository   string
	DownloadBase string
	License      string
	Description  string
	BuilderID    string
	WorkflowPath string
	InvocationID string
	Artifacts    []ReleaseArtifact
	Dependencies []Dependency
	ChecksumsSHA string
}

func normalizeReleaseSpec(spec ReleaseSpec) (ReleaseSpec, error) {
	if _, err := ParseSemver(spec.Version); err != nil {
		return ReleaseSpec{}, fmt.Errorf("%w: invalid release version %q: %v", ErrInvalidOptions, spec.Version, err)
	}
	spec.Version = NormalizeVersion(spec.Version)
	if strings.TrimSpace(spec.Name) == "" {
		spec.Name = "gag"
	}
	if strings.TrimSpace(spec.Commit) == "" {
		spec.Commit = "unknown"
	}
	if strings.TrimSpace(spec.BuildDate) == "" {
		spec.BuildDate = defaultBuildDate
	}
	if strings.TrimSpace(spec.Repository) == "" {
		spec.Repository = DefaultRepositoryURL
	}
	spec.Repository = strings.TrimRight(spec.Repository, "/")
	if strings.TrimSpace(spec.DownloadBase) == "" {
		spec.DownloadBase = spec.Repository + "/releases/download/" + TagVersion(spec.Version)
	}
	spec.DownloadBase = strings.TrimRight(spec.DownloadBase, "/")
	if strings.TrimSpace(spec.License) == "" {
		spec.License = defaultLicense
	}
	if strings.TrimSpace(spec.Description) == "" {
		spec.Description = defaultDescription
	}
	if strings.TrimSpace(spec.WorkflowPath) == "" {
		spec.WorkflowPath = defaultWorkflowPath
	}
	if strings.TrimSpace(spec.BuilderID) == "" {
		spec.BuilderID = spec.Repository + "/" + spec.WorkflowPath
	}
	if strings.TrimSpace(spec.InvocationID) == "" {
		spec.InvocationID = fmt.Sprintf("%s/actions/releases/%s/%s", spec.Repository, TagVersion(spec.Version), spec.Commit)
	}

	artifacts := make([]ReleaseArtifact, len(spec.Artifacts))
	copy(artifacts, spec.Artifacts)
	for i := range artifacts {
		artifacts[i].SHA256 = strings.ToLower(strings.TrimSpace(artifacts[i].SHA256))
	}
	sort.Slice(artifacts, func(i, j int) bool {
		return artifacts[i].Name < artifacts[j].Name
	})
	spec.Artifacts = artifacts

	deps := make([]Dependency, len(spec.Dependencies))
	copy(deps, spec.Dependencies)
	sort.Slice(deps, func(i, j int) bool {
		if deps[i].Name != deps[j].Name {
			return deps[i].Name < deps[j].Name
		}
		return deps[i].Version < deps[j].Version
	})
	spec.Dependencies = deps

	return spec, nil
}

// deterministicUUIDv5Style produces a repeatable RFC 4122 UUID string from seed.
func deterministicUUID(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	// Set version (5) and variant (RFC 4122) bits for valid UUID syntax.
	sum[6] = (sum[6] & 0x0f) | 0x50
	sum[8] = (sum[8] & 0x3f) | 0x80
	h := hex.EncodeToString(sum[:16])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

// --- CycloneDX 1.5 JSON Generator ---

type cdxBOM struct {
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     cdxMetadata     `json:"metadata"`
	Components   []cdxComponent  `json:"components"`
	Dependencies []cdxDependency `json:"dependencies"`
}

type cdxMetadata struct {
	Timestamp string       `json:"timestamp"`
	Tools     []cdxTool    `json:"tools"`
	Component cdxComponent `json:"component"`
}

type cdxTool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type cdxComponent struct {
	Type     string       `json:"type"`
	BOMRef   string       `json:"bom-ref"`
	Name     string       `json:"name"`
	Version  string       `json:"version"`
	PURL     string       `json:"purl,omitempty"`
	Licenses []cdxLicense `json:"licenses,omitempty"`
	Hashes   []cdxHash    `json:"hashes,omitempty"`
}

type cdxLicense struct {
	License cdxLicenseID `json:"license"`
}

type cdxLicenseID struct {
	ID string `json:"id"`
}

type cdxHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// GenerateCycloneDX generates a deterministic CycloneDX 1.5 JSON SBOM.
func GenerateCycloneDX(spec ReleaseSpec) ([]byte, error) {
	s, err := normalizeReleaseSpec(spec)
	if err != nil {
		return nil, err
	}

	rootRef := fmt.Sprintf("pkg:golang/github.com/peter061112/%s@%s", s.Name, TagVersion(s.Version))
	rootComp := cdxComponent{
		Type:    "application",
		BOMRef:  rootRef,
		Name:    s.Name,
		Version: s.Version,
		PURL:    rootRef,
		Licenses: []cdxLicense{
			{License: cdxLicenseID{ID: s.License}},
		},
	}

	components := make([]cdxComponent, 0, len(s.Dependencies)+len(s.Artifacts))
	dependsOn := make([]string, 0, len(s.Dependencies))

	for _, dep := range s.Dependencies {
		purl := strings.TrimSpace(dep.PURL)
		if purl == "" {
			purl = fmt.Sprintf("pkg:golang/%s@%s", dep.Name, dep.Version)
		}
		comp := cdxComponent{
			Type:    "library",
			BOMRef:  purl,
			Name:    dep.Name,
			Version: dep.Version,
			PURL:    purl,
		}
		if dep.License != "" {
			comp.Licenses = []cdxLicense{{License: cdxLicenseID{ID: dep.License}}}
		}
		if isValidSHA256Hex(dep.SHA256) {
			comp.Hashes = []cdxHash{{Alg: "SHA-256", Content: strings.ToLower(dep.SHA256)}}
		}
		components = append(components, comp)
		dependsOn = append(dependsOn, purl)
	}

	for _, art := range s.Artifacts {
		ref := fmt.Sprintf("artifact:%s@%s", art.Name, s.Version)
		comp := cdxComponent{
			Type:    "file",
			BOMRef:  ref,
			Name:    art.Name,
			Version: s.Version,
		}
		if isValidSHA256Hex(art.SHA256) {
			comp.Hashes = []cdxHash{{Alg: "SHA-256", Content: art.SHA256}}
		}
		components = append(components, comp)
	}

	bom := cdxBOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.5",
		SerialNumber: "urn:uuid:" + deterministicUUID("cyclonedx:"+s.Name+":"+s.Version+":"+s.Commit),
		Version:      1,
		Metadata: cdxMetadata{
			Timestamp: s.BuildDate,
			Tools: []cdxTool{
				{Vendor: "gag", Name: "gag-supplychain", Version: s.Version},
			},
			Component: rootComp,
		},
		Components: components,
		Dependencies: []cdxDependency{
			{Ref: rootRef, DependsOn: dependsOn},
		},
	}

	out, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// --- SPDX 2.3 JSON Generator ---

type spdxDocument struct {
	SPDXVersion       string             `json:"spdxVersion"`
	DataLicense       string             `json:"dataLicense"`
	SPDXID            string             `json:"SPDXID"`
	Name              string             `json:"name"`
	DocumentNamespace string             `json:"documentNamespace"`
	CreationInfo      spdxCreationInfo   `json:"creationInfo"`
	Packages          []spdxPackage      `json:"packages"`
	Relationships     []spdxRelationship `json:"relationships"`
}

type spdxCreationInfo struct {
	Created            string   `json:"created"`
	Creators           []string `json:"creators"`
	LicenseListVersion string   `json:"licenseListVersion"`
}

type spdxPackage struct {
	SPDXID           string            `json:"SPDXID"`
	Name             string            `json:"name"`
	VersionInfo      string            `json:"versionInfo"`
	DownloadLocation string            `json:"downloadLocation"`
	FilesAnalyzed    bool              `json:"filesAnalyzed"`
	LicenseConcluded string            `json:"licenseConcluded"`
	LicenseDeclared  string            `json:"licenseDeclared"`
	CopyrightText    string            `json:"copyrightText"`
	Checksums        []spdxChecksum    `json:"checksums,omitempty"`
	ExternalRefs     []spdxExternalRef `json:"externalRefs,omitempty"`
}

type spdxChecksum struct {
	Algorithm     string `json:"algorithm"`
	ChecksumValue string `json:"checksumValue"`
}

type spdxExternalRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

type spdxRelationship struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelationshipType   string `json:"relationshipType"`
	RelatedSPDXElement string `json:"relatedSpdxElement"`
}

// GenerateSPDX generates a deterministic SPDX 2.3 JSON SBOM.
func GenerateSPDX(spec ReleaseSpec) ([]byte, error) {
	s, err := normalizeReleaseSpec(spec)
	if err != nil {
		return nil, err
	}

	rootID := "SPDXRef-Package-" + sanitizeSPDXID(s.Name)
	rootPURL := fmt.Sprintf("pkg:golang/github.com/peter061112/%s@%s", s.Name, TagVersion(s.Version))
	packages := []spdxPackage{
		{
			SPDXID:           rootID,
			Name:             s.Name,
			VersionInfo:      s.Version,
			DownloadLocation: s.Repository + "/releases/tag/" + TagVersion(s.Version),
			FilesAnalyzed:    false,
			LicenseConcluded: s.License,
			LicenseDeclared:  s.License,
			CopyrightText:    "NOASSERTION",
			ExternalRefs: []spdxExternalRef{
				{
					ReferenceCategory: "PACKAGE-MANAGER",
					ReferenceType:     "purl",
					ReferenceLocator:  rootPURL,
				},
			},
		},
	}

	relationships := []spdxRelationship{
		{
			SPDXElementID:      "SPDXRef-DOCUMENT",
			RelationshipType:   "DESCRIBES",
			RelatedSPDXElement: rootID,
		},
	}

	for i, dep := range s.Dependencies {
		depID := fmt.Sprintf("SPDXRef-Dep-%d-%s", i+1, sanitizeSPDXID(dep.Name))
		purl := strings.TrimSpace(dep.PURL)
		if purl == "" {
			purl = fmt.Sprintf("pkg:golang/%s@%s", dep.Name, dep.Version)
		}
		lic := dep.License
		if lic == "" {
			lic = "NOASSERTION"
		}
		pkg := spdxPackage{
			SPDXID:           depID,
			Name:             dep.Name,
			VersionInfo:      dep.Version,
			DownloadLocation: "NOASSERTION",
			FilesAnalyzed:    false,
			LicenseConcluded: lic,
			LicenseDeclared:  lic,
			CopyrightText:    "NOASSERTION",
			ExternalRefs: []spdxExternalRef{
				{
					ReferenceCategory: "PACKAGE-MANAGER",
					ReferenceType:     "purl",
					ReferenceLocator:  purl,
				},
			},
		}
		if isValidSHA256Hex(dep.SHA256) {
			pkg.Checksums = []spdxChecksum{{Algorithm: "SHA256", ChecksumValue: strings.ToLower(dep.SHA256)}}
		}
		packages = append(packages, pkg)
		relationships = append(relationships, spdxRelationship{
			SPDXElementID:      rootID,
			RelationshipType:   "DEPENDS_ON",
			RelatedSPDXElement: depID,
		})
	}

	for i, art := range s.Artifacts {
		artID := fmt.Sprintf("SPDXRef-Artifact-%d-%s", i+1, sanitizeSPDXID(art.Name))
		dl := art.URL
		if dl == "" {
			dl = s.DownloadBase + "/" + art.Name
		}
		pkg := spdxPackage{
			SPDXID:           artID,
			Name:             art.Name,
			VersionInfo:      s.Version,
			DownloadLocation: dl,
			FilesAnalyzed:    false,
			LicenseConcluded: s.License,
			LicenseDeclared:  s.License,
			CopyrightText:    "NOASSERTION",
		}
		if isValidSHA256Hex(art.SHA256) {
			pkg.Checksums = []spdxChecksum{{Algorithm: "SHA256", ChecksumValue: art.SHA256}}
		}
		packages = append(packages, pkg)
		relationships = append(relationships, spdxRelationship{
			SPDXElementID:      artID,
			RelationshipType:   "GENERATED_FROM",
			RelatedSPDXElement: rootID,
		})
	}

	doc := spdxDocument{
		SPDXVersion:       "SPDX-2.3",
		DataLicense:       "CC0-1.0",
		SPDXID:            "SPDXRef-DOCUMENT",
		Name:              fmt.Sprintf("%s-%s", s.Name, s.Version),
		DocumentNamespace: fmt.Sprintf("%s/releases/tag/%s/spdx/%s", s.Repository, TagVersion(s.Version), deterministicUUID("spdx:"+s.Name+":"+s.Version+":"+s.Commit)),
		CreationInfo: spdxCreationInfo{
			Created:            s.BuildDate,
			Creators:           []string{"Tool: gag-supplychain-" + s.Version},
			LicenseListVersion: "3.24",
		},
		Packages:      packages,
		Relationships: relationships,
	}

	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func sanitizeSPDXID(in string) string {
	var b strings.Builder
	for i := 0; i < len(in); i++ {
		c := in[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	res := strings.Trim(b.String(), "-")
	if res == "" {
		return "component"
	}
	return res
}

// --- SLSA v1.0 in-toto Provenance JSONL Generator ---

type inTotoStatement struct {
	Type          string        `json:"_type"`
	Subject       []slsaSubject `json:"subject"`
	PredicateType string        `json:"predicateType"`
	Predicate     slsaPredicate `json:"predicate"`
}

type slsaSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type slsaPredicate struct {
	BuildDefinition slsaBuildDefinition `json:"buildDefinition"`
	RunDetails      slsaRunDetails      `json:"runDetails"`
}

type slsaBuildDefinition struct {
	BuildType            string                   `json:"buildType"`
	ExternalParameters   map[string]any           `json:"externalParameters"`
	InternalParameters   map[string]string        `json:"internalParameters"`
	ResolvedDependencies []slsaResourceDescriptor `json:"resolvedDependencies"`
}

type slsaRunDetails struct {
	Builder    slsaBuilder              `json:"builder"`
	Metadata   slsaBuildMetadata        `json:"metadata"`
	Byproducts []slsaResourceDescriptor `json:"byproducts,omitempty"`
}

type slsaBuilder struct {
	ID string `json:"id"`
}

type slsaBuildMetadata struct {
	InvocationID string `json:"invocationId"`
	StartedOn    string `json:"startedOn"`
	FinishedOn   string `json:"finishedOn"`
}

type slsaResourceDescriptor struct {
	Name   string            `json:"name,omitempty"`
	URI    string            `json:"uri,omitempty"`
	Digest map[string]string `json:"digest,omitempty"`
}

// GenerateSLSAProvenance generates a deterministic SLSA v1.0 in-toto JSONL provenance statement.
func GenerateSLSAProvenance(spec ReleaseSpec) ([]byte, error) {
	s, err := normalizeReleaseSpec(spec)
	if err != nil {
		return nil, err
	}
	if len(s.Artifacts) == 0 {
		return nil, fmt.Errorf("%w: SLSA provenance requires at least one release artifact", ErrInvalidOptions)
	}

	subjects := make([]slsaSubject, 0, len(s.Artifacts))
	for _, art := range s.Artifacts {
		if strings.TrimSpace(art.Name) == "" {
			return nil, fmt.Errorf("%w: artifact name must not be empty", ErrInvalidOptions)
		}
		if !isValidSHA256Hex(art.SHA256) {
			return nil, fmt.Errorf("%w: artifact %q has invalid SHA-256 digest", ErrInvalidOptions, art.Name)
		}
		subjects = append(subjects, slsaSubject{
			Name:   art.Name,
			Digest: map[string]string{"sha256": art.SHA256},
		})
	}

	resolvedDeps := []slsaResourceDescriptor{
		{
			URI:    fmt.Sprintf("git+%s@refs/tags/%s", s.Repository, TagVersion(s.Version)),
			Digest: map[string]string{"gitCommit": s.Commit},
		},
	}

	var byproducts []slsaResourceDescriptor
	if isValidSHA256Hex(s.ChecksumsSHA) {
		byproducts = append(byproducts, slsaResourceDescriptor{
			Name:   "SHA256SUMS",
			Digest: map[string]string{"sha256": strings.ToLower(s.ChecksumsSHA)},
		})
	}

	stmt := inTotoStatement{
		Type:          "https://in-toto.io/Statement/v1",
		Subject:       subjects,
		PredicateType: "https://slsa.dev/provenance/v1",
		Predicate: slsaPredicate{
			BuildDefinition: slsaBuildDefinition{
				BuildType: defaultSLSABuildTyp,
				ExternalParameters: map[string]any{
					"workflow": map[string]string{
						"ref":        "refs/tags/" + TagVersion(s.Version),
						"repository": s.Repository,
						"path":       s.WorkflowPath,
					},
					"version": TagVersion(s.Version),
				},
				InternalParameters: map[string]string{
					"cgo_enabled": "0",
					"trimpath":    "true",
					"buildvcs":    "false",
				},
				ResolvedDependencies: resolvedDeps,
			},
			RunDetails: slsaRunDetails{
				Builder: slsaBuilder{ID: s.BuilderID},
				Metadata: slsaBuildMetadata{
					InvocationID: s.InvocationID,
					StartedOn:    s.BuildDate,
					FinishedOn:   s.BuildDate,
				},
				Byproducts: byproducts,
			},
		},
	}

	// JSONL: single compact JSON line terminated by '\n'.
	line, err := json.Marshal(stmt)
	if err != nil {
		return nil, err
	}
	return append(line, '\n'), nil
}

// --- Homebrew Formula Generator ---

// GenerateHomebrewFormula renders a deterministic Homebrew Formula (`gag.rb`)
// covering macOS (arm64/amd64) and Linux (arm64/amd64) over HTTPS.
func GenerateHomebrewFormula(spec ReleaseSpec) (string, error) {
	s, err := normalizeReleaseSpec(spec)
	if err != nil {
		return "", err
	}

	findArtifact := func(goos, goarch string) (ReleaseArtifact, error) {
		expectedName := ArchiveName(s.Version, goos, goarch)
		for _, art := range s.Artifacts {
			if (strings.EqualFold(art.OS, goos) && strings.EqualFold(art.Arch, goarch)) || art.Name == expectedName {
				if !isValidSHA256Hex(art.SHA256) {
					return ReleaseArtifact{}, fmt.Errorf("%w: invalid SHA-256 for %s/%s", ErrInvalidOptions, goos, goarch)
				}
				urlStr := strings.TrimSpace(art.URL)
				if urlStr == "" {
					urlStr = s.DownloadBase + "/" + art.Name
				}
				if _, uErr := ValidateHTTPSURL(urlStr); uErr != nil {
					return ReleaseArtifact{}, uErr
				}
				art.URL = urlStr
				return art, nil
			}
		}
		return ReleaseArtifact{}, fmt.Errorf("%w: missing %s/%s release artifact for Homebrew formula", ErrInvalidOptions, goos, goarch)
	}

	darwinArm, err := findArtifact("darwin", "arm64")
	if err != nil {
		return "", err
	}
	darwinAmd, err := findArtifact("darwin", "amd64")
	if err != nil {
		return "", err
	}
	linuxArm, err := findArtifact("linux", "arm64")
	if err != nil {
		return "", err
	}
	linuxAmd, err := findArtifact("linux", "amd64")
	if err != nil {
		return "", err
	}

	var b strings.Builder
	fmt.Fprintf(&b, "class Gag < Formula\n")
	fmt.Fprintf(&b, "  desc %q\n", s.Description)
	fmt.Fprintf(&b, "  homepage %q\n", s.Repository)
	fmt.Fprintf(&b, "  version %q\n", s.Version)
	fmt.Fprintf(&b, "  license %q\n\n", s.License)

	fmt.Fprintf(&b, "  on_macos do\n")
	fmt.Fprintf(&b, "    on_arm do\n")
	fmt.Fprintf(&b, "      url %q\n", darwinArm.URL)
	fmt.Fprintf(&b, "      sha256 %q\n", darwinArm.SHA256)
	fmt.Fprintf(&b, "    end\n\n")
	fmt.Fprintf(&b, "    on_intel do\n")
	fmt.Fprintf(&b, "      url %q\n", darwinAmd.URL)
	fmt.Fprintf(&b, "      sha256 %q\n", darwinAmd.SHA256)
	fmt.Fprintf(&b, "    end\n")
	fmt.Fprintf(&b, "  end\n\n")

	fmt.Fprintf(&b, "  on_linux do\n")
	fmt.Fprintf(&b, "    on_arm do\n")
	fmt.Fprintf(&b, "      url %q\n", linuxArm.URL)
	fmt.Fprintf(&b, "      sha256 %q\n", linuxArm.SHA256)
	fmt.Fprintf(&b, "    end\n\n")
	fmt.Fprintf(&b, "    on_intel do\n")
	fmt.Fprintf(&b, "      url %q\n", linuxAmd.URL)
	fmt.Fprintf(&b, "      sha256 %q\n", linuxAmd.SHA256)
	fmt.Fprintf(&b, "    end\n")
	fmt.Fprintf(&b, "  end\n\n")

	fmt.Fprintf(&b, "  def install\n")
	fmt.Fprintf(&b, "    bin.install \"gag\"\n")
	fmt.Fprintf(&b, "  end\n\n")

	fmt.Fprintf(&b, "  test do\n")
	fmt.Fprintf(&b, "    assert_match version.to_s, shell_output(\"#{bin}/gag --version\")\n")
	fmt.Fprintf(&b, "  end\n")
	fmt.Fprintf(&b, "end\n")

	return b.String(), nil
}

// --- Deterministic Release Archive Builder ---

// BuildReleaseArchive creates a deterministic .tar.gz (Unix) or .zip (Windows)
// release archive containing the binary and optional extra files (e.g. LICENSE, README.md).
func BuildReleaseArchive(goos string, binData []byte, extraFiles map[string][]byte) ([]byte, error) {
	if len(binData) == 0 {
		return nil, fmt.Errorf("%w: empty binary payload", ErrInvalidOptions)
	}
	binName := BinaryName(goos)
	entries := make(map[string]archiveEntry, len(extraFiles)+1)
	for name, content := range extraFiles {
		clean, err := sanitizeArchiveEntryName(name)
		if err != nil || clean == "." {
			return nil, fmt.Errorf("%w: invalid archive extra file name %q", ErrInvalidOptions, name)
		}
		entries[clean] = archiveEntry{data: content, mode: 0o644}
	}
	entries[binName] = archiveEntry{data: binData, mode: 0o755}

	if strings.EqualFold(goos, "windows") {
		return writeDeterministicZip(entries)
	}
	return writeDeterministicTarGz(entries)
}

type archiveEntry struct {
	data []byte
	mode int64
}

func writeDeterministicTarGz(entries map[string]archiveEntry) ([]byte, error) {
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	gzw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	gzw.ModTime = deterministicArchiveTime
	gzw.OS = 255 // unknown OS for reproducibility

	tw := tar.NewWriter(gzw)
	for _, name := range names {
		entry := entries[name]
		hdr := &tar.Header{
			Name:     name,
			Mode:     entry.mode,
			Size:     int64(len(entry.data)),
			ModTime:  deterministicArchiveTime,
			Typeflag: tar.TypeReg,
			Uid:      0,
			Gid:      0,
			Uname:    "",
			Gname:    "",
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gzw.Close()
			return nil, err
		}
		if _, err := tw.Write(entry.data); err != nil {
			_ = tw.Close()
			_ = gzw.Close()
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		_ = gzw.Close()
		return nil, err
	}
	if err := gzw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeDeterministicZip(entries map[string]archiveEntry) ([]byte, error) {
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range names {
		entry := entries[name]
		fh := &zip.FileHeader{
			Name:     name,
			Method:   zip.Deflate,
			Modified: deterministicArchiveTime,
		}
		fh.SetMode(os.FileMode(entry.mode))
		w, err := zw.CreateHeader(fh)
		if err != nil {
			_ = zw.Close()
			return nil, err
		}
		if _, err := w.Write(entry.data); err != nil {
			_ = zw.Close()
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// --- Air-Gapped Offline Bundle Builder & Verifier/Installer ---

const (
	// MaxTotalExtractBytes caps cumulative extracted bytes across all entries in an air-gapped bundle.
	MaxTotalExtractBytes int64 = 256 << 20 // 256 MiB
	// MaxExtractEntries caps the total number of tar entries processed in an air-gapped bundle.
	MaxExtractEntries int = 4096
)

// ExtractLimits configures cumulative total-byte and entry-count caps for tar.gz extraction.
type ExtractLimits struct {
	MaxTotalBytes int64
	MaxEntries    int
}

// AirGappedBundleOptions configures deterministic creation of an offline
// air-gapped installation bundle (`.tar.gz`).
type AirGappedBundleOptions struct {
	Version      string
	OutputPath   string
	Archives     map[string][]byte // archive filename -> raw archive bytes
	ArchivePaths []string          // optional on-disk archive paths to include
	PrivateKey   ed25519.PrivateKey
	PublicKey    ed25519.PublicKey // optional explicit public key embedded in install-offline.sh (derived from PrivateKey when set)
	Signature    []byte            // optional pre-computed SHA256SUMS.sig
	ExtraFiles   map[string][]byte // optional SBOMs / provenance / docs
}

// AirGappedBundleResult reports the built offline bundle and its cryptographic artifacts.
type AirGappedBundleResult struct {
	Version      string
	BundlePath   string
	BundleSHA256 string
	Checksums    []byte
	Signature    []byte
	Files        []string
}

// BuildAirGappedBundle packages platform archives, deterministic SHA256SUMS,
// Ed25519 SHA256SUMS.sig, an offline install script (`install-offline.sh`),
// and optional SBOM/provenance files into a deterministic `.tar.gz` bundle.
func BuildAirGappedBundle(opts AirGappedBundleOptions) (*AirGappedBundleResult, error) {
	if _, err := ParseSemver(opts.Version); err != nil {
		return nil, fmt.Errorf("%w: invalid bundle version %q: %v", ErrInvalidOptions, opts.Version, err)
	}
	if strings.TrimSpace(opts.OutputPath) == "" {
		return nil, fmt.Errorf("%w: OutputPath is required", ErrInvalidOptions)
	}

	archives := make(map[string][]byte, len(opts.Archives)+len(opts.ArchivePaths))
	for name, data := range opts.Archives {
		clean, err := sanitizeArchiveEntryName(name)
		if err != nil || strings.Contains(clean, "/") || clean == "." {
			return nil, fmt.Errorf("%w: invalid archive filename %q", ErrInvalidOptions, name)
		}
		if len(data) == 0 {
			return nil, fmt.Errorf("%w: empty archive %q", ErrInvalidOptions, name)
		}
		archives[clean] = data
	}
	for _, p := range opts.ArchivePaths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("upgrade: read archive %s: %w", p, err)
		}
		name := filepath.Base(p)
		if len(data) == 0 {
			return nil, fmt.Errorf("%w: empty archive %q", ErrInvalidOptions, name)
		}
		archives[name] = data
	}
	if len(archives) == 0 {
		return nil, fmt.Errorf("%w: at least one platform archive is required", ErrInvalidOptions)
	}

	checksumMap := make(map[string]string, len(archives))
	for name, data := range archives {
		checksumMap[name] = SHA256Bytes(data)
	}
	sumsBytes, err := FormatChecksums(checksumMap)
	if err != nil {
		return nil, err
	}

	var sigBytes []byte
	switch {
	case len(opts.PrivateKey) > 0:
		sigBytes, err = SignChecksums(opts.PrivateKey, sumsBytes)
		if err != nil {
			return nil, err
		}
	case len(opts.Signature) > 0:
		sigBytes = append([]byte(nil), opts.Signature...)
	default:
		return nil, fmt.Errorf("%w: PrivateKey or pre-computed Signature is required", ErrInvalidOptions)
	}

	bundleEntries := make(map[string]archiveEntry, len(archives)+len(opts.ExtraFiles)+3)
	for name, data := range archives {
		bundleEntries[name] = archiveEntry{data: data, mode: 0o644}
	}
	for name, data := range opts.ExtraFiles {
		clean, err := sanitizeArchiveEntryName(name)
		if err != nil || clean == "." {
			return nil, fmt.Errorf("%w: invalid extra file name %q", ErrInvalidOptions, name)
		}
		bundleEntries[clean] = archiveEntry{data: data, mode: 0o644}
	}
	bundleEntries["SHA256SUMS"] = archiveEntry{data: sumsBytes, mode: 0o644}
	bundleEntries["SHA256SUMS.sig"] = archiveEntry{data: sigBytes, mode: 0o644}
	scriptPubKey := opts.PublicKey
	if len(scriptPubKey) == 0 && len(opts.PrivateKey) == ed25519.PrivateKeySize {
		scriptPubKey = opts.PrivateKey.Public().(ed25519.PublicKey)
	}
	if len(scriptPubKey) == 0 {
		scriptPubKey = DefaultReleasePublicKey()
	}
	bundleEntries["install-offline.sh"] = archiveEntry{
		data: []byte(renderOfflineInstallScript(NormalizeVersion(opts.Version), scriptPubKey)),
		mode: 0o755,
	}

	bundleBytes, err := writeDeterministicTarGz(bundleEntries)
	if err != nil {
		return nil, fmt.Errorf("upgrade: write air-gapped bundle: %w", err)
	}

	outDir := filepath.Dir(opts.OutputPath)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, fmt.Errorf("upgrade: create bundle output dir: %w", err)
	}
	tmpPath := opts.OutputPath + ".tmp"
	if err := os.WriteFile(tmpPath, bundleBytes, 0o644); err != nil {
		return nil, fmt.Errorf("upgrade: write bundle temp file: %w", err)
	}
	if err := os.Rename(tmpPath, opts.OutputPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("upgrade: finalize bundle file: %w", err)
	}

	files := make([]string, 0, len(bundleEntries))
	for name := range bundleEntries {
		files = append(files, name)
	}
	sort.Strings(files)

	return &AirGappedBundleResult{
		Version:      NormalizeVersion(opts.Version),
		BundlePath:   opts.OutputPath,
		BundleSHA256: SHA256Bytes(bundleBytes),
		Checksums:    sumsBytes,
		Signature:    sigBytes,
		Files:        files,
	}, nil
}

func encodeEd25519PublicKeyPEM(pub ed25519.PublicKey) string {
	if len(pub) != ed25519.PublicKeySize || isForbiddenTestPublicKey(pub) {
		return ""
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	})))
}

func renderOfflineInstallScript(version string, pub ed25519.PublicKey) string {
	pinnedPEM := encodeEd25519PublicKeyPEM(pub)
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

# Self-contained offline installer for gag v%s (zero network access).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="${GAG_INSTALL_DIR:-${HOME}/.local/bin}"
PUBKEY_ARG="${GAG_RELEASE_PUBKEY_FILE:-}"
PINNED_PUBKEY_PEM='%s'

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install-dir)
      [[ $# -ge 2 ]] || { echo "error: --install-dir requires a value" >&2; exit 2; }
      INSTALL_DIR="$2"
      shift 2
      ;;
    --pubkey)
      [[ $# -ge 2 ]] || { echo "error: --pubkey requires a value" >&2; exit 2; }
      PUBKEY_ARG="$2"
      shift 2
      ;;
    *)
      echo "error: unknown option: $1" >&2
      exit 2
      ;;
  esac
done

case "$(uname -s)" in
  Linux)  OS="linux" ;;
  Darwin) OS="darwin" ;;
  *) echo "error: unsupported OS $(uname -s)" >&2; exit 1 ;;
esac

case "$(uname -m)" in
  x86_64|amd64)  ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) echo "error: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

ARCHIVE="gag_%s_${OS}_${ARCH}.tar.gz"
SUMS="${SCRIPT_DIR}/SHA256SUMS"
SIG="${SCRIPT_DIR}/SHA256SUMS.sig"
[[ -f "${SUMS}" ]] || { echo "error: missing SHA256SUMS" >&2; exit 1; }
[[ -f "${SIG}" ]] || { echo "error: missing SHA256SUMS.sig" >&2; exit 1; }
[[ -f "${SCRIPT_DIR}/${ARCHIVE}" ]] || { echo "error: missing ${ARCHIVE}" >&2; exit 1; }

VERIFY_DIR="$(mktemp -d)"
STAGE_DIR=""
cleanup() {
  rm -rf "${VERIFY_DIR}"
  if [[ -n "${STAGE_DIR}" ]]; then
    rm -rf "${STAGE_DIR}"
  fi
}
trap cleanup EXIT

# Cryptographically verify Ed25519 SHA256SUMS.sig BEFORE trusting SHA256SUMS or extracting archives.
command -v openssl >/dev/null 2>&1 || { echo "error: openssl is required to cryptographically verify SHA256SUMS.sig" >&2; exit 1; }

PUBKEY_FILE="${VERIFY_DIR}/release.pub.pem"
if [[ -n "${PUBKEY_ARG}" ]]; then
  [[ -f "${PUBKEY_ARG}" ]] || { echo "error: public key file not found: ${PUBKEY_ARG}" >&2; exit 1; }
  cp "${PUBKEY_ARG}" "${PUBKEY_FILE}"
elif [[ -n "${GAG_RELEASE_PUBKEY_PEM:-}" ]]; then
  printf '%%s\n' "${GAG_RELEASE_PUBKEY_PEM}" > "${PUBKEY_FILE}"
elif [[ -n "${PINNED_PUBKEY_PEM}" ]]; then
  printf '%%s\n' "${PINNED_PUBKEY_PEM}" > "${PUBKEY_FILE}"
else
  echo "error: no Ed25519 release public key configured (pass --pubkey <pem> or set GAG_RELEASE_PUBKEY_PEM)" >&2
  exit 1
fi

SIG_RAW="${VERIFY_DIR}/SHA256SUMS.sig.raw"
SIG_BYTES="$(wc -c < "${SIG}" | tr -d '[:space:]')"
if [[ "${SIG_BYTES}" -eq 64 ]]; then
  cp "${SIG}" "${SIG_RAW}"
else
  tr -d '\r\n[:space:]' < "${SIG}" | openssl base64 -d -A > "${SIG_RAW}" 2>/dev/null || {
    echo "error: failed to decode Ed25519 signature SHA256SUMS.sig" >&2
    exit 1
  }
fi
if [[ "$(wc -c < "${SIG_RAW}" | tr -d '[:space:]')" -ne 64 ]]; then
  echo "error: invalid decoded Ed25519 signature length in SHA256SUMS.sig" >&2
  exit 1
fi

if ! openssl pkeyutl -verify -pubin -inkey "${PUBKEY_FILE}" -rawin -in "${SUMS}" -sigfile "${SIG_RAW}" >/dev/null 2>&1; then
  echo "error: Ed25519 signature verification failed for SHA256SUMS.sig" >&2
  exit 1
fi

EXPECTED="$(awk -v name="${ARCHIVE}" '$2 == name || $2 == "*" name { print $1; exit }' "${SUMS}")"
[[ -n "${EXPECTED}" ]] || { echo "error: ${ARCHIVE} missing from SHA256SUMS" >&2; exit 1; }

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${SCRIPT_DIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${SCRIPT_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  echo "error: sha256sum or shasum required" >&2
  exit 1
fi

if [[ "${ACTUAL}" != "${EXPECTED}" ]]; then
  echo "error: SHA-256 mismatch for ${ARCHIVE}" >&2
  exit 1
fi

mkdir -p "${INSTALL_DIR}"
STAGE_DIR="$(mktemp -d "${INSTALL_DIR}/.gag-offline-XXXXXX")"

tar -xzf "${SCRIPT_DIR}/${ARCHIVE}" -C "${STAGE_DIR}"
chmod 0755 "${STAGE_DIR}/gag"
"${STAGE_DIR}/gag" --version >/dev/null

if [[ -f "${INSTALL_DIR}/gag" ]]; then
  cp "${INSTALL_DIR}/gag" "${STAGE_DIR}/prev.tmp"
  chmod 0755 "${STAGE_DIR}/prev.tmp"
  mv -f "${STAGE_DIR}/prev.tmp" "${INSTALL_DIR}/gag.gag.prev"
fi
mv -f "${STAGE_DIR}/gag" "${INSTALL_DIR}/gag"
echo "installed ${INSTALL_DIR}/gag (v%s)"
`, version, pinnedPEM, version, version)
}

// OfflineInstallOptions configures zero-network verification and installation
// from an Air-Gapped Bundle `.tar.gz`.
type OfflineInstallOptions struct {
	BundlePath           string
	TargetPath           string
	Version              string // optional; inferred from SHA256SUMS when empty
	TargetOS             string // defaults to runtime.GOOS
	TargetArch           string // defaults to runtime.GOARCH
	PublicKey            ed25519.PublicKey
	PackageProber        PackageProber
	SelfTestRunner       SelfTestRunner
	SelfTestTimeout      time.Duration
	MaxTotalExtractBytes int64 // defaults to MaxTotalExtractBytes (256 MiB)
	MaxExtractEntries    int   // defaults to MaxExtractEntries (4096)
}

// VerifyAndInstallAirGappedBundle verifies and installs/upgrades gag directly
// from a local Air-Gapped Bundle with ZERO network access, enforcing all gates:
// Gate 1 (managed path guard), Gate 3a (Ed25519 signature), Gate 3b (SHA-256
// checksum), Gate 3c (binary OS/arch header), and Gate 4 (staged `--version`
// self-test, `.gag.prev` backup, atomic rename, and staging cleanup).
func VerifyAndInstallAirGappedBundle(ctx context.Context, opts OfflineInstallOptions) (*UpgradeResult, error) {
	if strings.TrimSpace(opts.BundlePath) == "" {
		return nil, fmt.Errorf("%w: BundlePath is required", ErrInvalidOptions)
	}
	targetPath := filepath.Clean(strings.TrimSpace(opts.TargetPath))
	if targetPath == "" || targetPath == "." {
		return nil, fmt.Errorf("%w: TargetPath is required", ErrInvalidOptions)
	}

	targetOS := strings.ToLower(strings.TrimSpace(opts.TargetOS))
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	targetArch := strings.ToLower(strings.TrimSpace(opts.TargetArch))
	if targetArch == "" {
		targetArch = runtime.GOARCH
	}

	pubKey := opts.PublicKey
	if len(pubKey) == 0 {
		pubKey = DefaultReleasePublicKey()
	}

	// Gate 1: Refuse overwriting package-manager managed binaries.
	if err := CheckManagedPath(ctx, targetPath, opts.PackageProber); err != nil {
		return nil, err
	}

	targetDir := filepath.Dir(targetPath)
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return nil, fmt.Errorf("upgrade: ensure target directory %s: %w", targetDir, err)
	}

	stagingDir, err := os.MkdirTemp(targetDir, ".gag-offline-*")
	if err != nil {
		return nil, fmt.Errorf("upgrade: create offline staging dir: %w", err)
	}
	defer func() {
		_ = os.RemoveAll(stagingDir)
	}()

	bundleExtractDir := filepath.Join(stagingDir, "bundle")
	if err := os.MkdirAll(bundleExtractDir, 0o700); err != nil {
		return nil, fmt.Errorf("upgrade: create bundle extract dir: %w", err)
	}
	if err := extractTarGzDirWithLimits(opts.BundlePath, bundleExtractDir, ExtractLimits{
		MaxTotalBytes: opts.MaxTotalExtractBytes,
		MaxEntries:    opts.MaxExtractEntries,
	}); err != nil {
		return nil, err
	}

	sumsBytes, err := os.ReadFile(filepath.Join(bundleExtractDir, "SHA256SUMS"))
	if err != nil {
		return nil, fmt.Errorf("%w: missing SHA256SUMS in bundle: %v", ErrArchiveInvalid, err)
	}
	sigBytes, err := os.ReadFile(filepath.Join(bundleExtractDir, "SHA256SUMS.sig"))
	if err != nil {
		return nil, fmt.Errorf("%w: missing SHA256SUMS.sig in bundle: %v", ErrInvalidSignature, err)
	}

	// Gate 3a: Verify Ed25519 signature over SHA256SUMS.
	if err := VerifyChecksumsSignature(pubKey, sumsBytes, sigBytes); err != nil {
		return nil, err
	}

	checksums, err := ParseChecksums(sumsBytes)
	if err != nil {
		return nil, err
	}

	targetVersion := strings.TrimSpace(opts.Version)
	var archiveName string
	if targetVersion != "" {
		if _, err := ParseSemver(targetVersion); err != nil {
			return nil, fmt.Errorf("%w: invalid version %q: %v", ErrInvalidOptions, targetVersion, err)
		}
		targetVersion = NormalizeVersion(targetVersion)
		archiveName = ArchiveName(targetVersion, targetOS, targetArch)
	} else {
		var found bool
		archiveName, targetVersion, found = findMatchingArchiveInChecksums(checksums, targetOS, targetArch)
		if !found {
			return nil, fmt.Errorf("%w: no archive for %s/%s in bundle SHA256SUMS", ErrChecksumMissing, targetOS, targetArch)
		}
	}

	expectedSHA, ok := checksums[archiveName]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrChecksumMissing, archiveName)
	}

	archivePath := filepath.Join(bundleExtractDir, archiveName)
	if _, err := os.Stat(archivePath); err != nil {
		return nil, fmt.Errorf("%w: archive %s missing from bundle: %v", ErrArchiveInvalid, archiveName, err)
	}

	return installVerifiedArchive(ctx, verifiedInstallParams{
		archivePath:     archivePath,
		archiveName:     archiveName,
		expectedSHA256:  expectedSHA,
		targetVersion:   targetVersion,
		binaryPath:      targetPath,
		stagingDir:      stagingDir,
		targetOS:        targetOS,
		targetArch:      targetArch,
		selfTestRunner:  opts.SelfTestRunner,
		selfTestTimeout: opts.SelfTestTimeout,
		offline:         true,
	})
}

func findMatchingArchiveInChecksums(checksums map[string]string, goos, goarch string) (string, string, bool) {
	ext := ".tar.gz"
	if strings.EqualFold(goos, "windows") {
		ext = ".zip"
	}
	suffix := fmt.Sprintf("_%s_%s%s", strings.ToLower(goos), strings.ToLower(goarch), ext)

	names := make([]string, 0, len(checksums))
	for name := range checksums {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		if strings.HasPrefix(name, "gag_") && strings.HasSuffix(name, suffix) {
			ver := strings.TrimPrefix(name, "gag_")
			ver = strings.TrimSuffix(ver, suffix)
			if _, err := ParseSemver(ver); err == nil {
				return name, NormalizeVersion(ver), true
			}
		}
	}
	return "", "", false
}

func extractTarGzDir(archivePath, destDir string) error {
	return extractTarGzDirWithLimits(archivePath, destDir, ExtractLimits{})
}

func extractTarGzDirWithLimits(archivePath, destDir string, limits ExtractLimits) error {
	maxTotalBytes := limits.MaxTotalBytes
	if maxTotalBytes <= 0 {
		maxTotalBytes = MaxTotalExtractBytes
	}
	maxEntries := limits.MaxEntries
	if maxEntries <= 0 {
		maxEntries = MaxExtractEntries
	}

	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("%w: open bundle gzip: %v", ErrArchiveInvalid, err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	var (
		totalBytes int64
		entryCount int
	)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: read bundle tar: %v", ErrArchiveInvalid, err)
		}
		entryCount++
		if entryCount > maxEntries {
			return fmt.Errorf("%w: bundle exceeds max entry count (%d)", ErrArchiveInvalid, maxEntries)
		}
		clean, err := sanitizeArchiveEntryName(hdr.Name)
		if err != nil {
			return err
		}
		if clean == "." {
			continue
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			return fmt.Errorf("%w: symlinks/hardlinks are forbidden in air-gapped bundle (%q)", ErrArchiveInvalid, hdr.Name)
		}
		outPath := filepath.Join(destDir, filepath.FromSlash(clean))
		if hdr.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(outPath, 0o700); err != nil {
				return err
			}
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		remaining := maxTotalBytes - totalBytes
		if remaining < 0 || hdr.Size < 0 || hdr.Size > remaining {
			return fmt.Errorf("%w: bundle cumulative extracted size exceeds limit of %d bytes", ErrArchiveInvalid, maxTotalBytes)
		}
		if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
			return err
		}
		mode := os.FileMode(0o600)
		if hdr.Mode&0o111 != 0 {
			mode = 0o700
		}
		perFileLimit := min(maxExtractFileBytes, remaining)
		written, err := writeLimitedFileCounted(outPath, tr, perFileLimit, mode)
		if err != nil {
			return err
		}
		totalBytes += written
		if totalBytes > maxTotalBytes {
			return fmt.Errorf("%w: bundle cumulative extracted size exceeds limit of %d bytes", ErrArchiveInvalid, maxTotalBytes)
		}
	}
	return nil
}
