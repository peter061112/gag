package acp

import (
	"context"
	"fmt"
	"strings"

	sdk "github.com/coder/acp-go-sdk"
)

// DefaultAvailableCommands builds the canonical ACP slash command list including
// core built-in commands, dynamically discovered MCP prompt commands, and active skills.
func DefaultAvailableCommands(mcpPrompts []MCPPromptDescriptor, activeSkills []string) []sdk.AvailableCommand {
	cmds := []sdk.AvailableCommand{
		{
			Name:        "compact",
			Description: "Compact conversation history into a clean checkpoint summary",
		},
		{
			Name:        "fork",
			Description: "Fork the current session into a new DAG branch preserving KV prefix",
		},
		{
			Name:        "model",
			Description: "Switch the active model for this session",
		},
		{
			Name:        "effort",
			Description: "Set reasoning thought_level (none|low|medium|high|xhigh|max|ultra)",
		},
	}
	for _, mp := range mcpPrompts {
		desc := mp.Description
		if desc == "" {
			desc = fmt.Sprintf("Invoke MCP prompt %s from server %s", mp.Prompt, mp.Server)
		}
		cmds = append(cmds, sdk.AvailableCommand{
			Name:        fmt.Sprintf("mcp:%s:%s", mp.Server, mp.Prompt),
			Description: desc,
		})
	}
	for _, sk := range activeSkills {
		sk = strings.TrimSpace(sk)
		if sk == "" {
			continue
		}
		cmds = append(cmds, sdk.AvailableCommand{
			Name:        "skill:" + sk,
			Description: "Activated skill " + sk,
		})
	}
	return cmds
}

// tryHandleSlashCommand intercepts built-in Slash commands inside session/prompt:
// /compact, /fork, /model, /effort, and /mcp:<server>:<prompt>.
func (a *Adapter) tryHandleSlashCommand(
	ctx context.Context,
	sess *activeSession,
	rawText string,
) (bool, sdk.PromptResponse, error) {
	trimmed := strings.TrimSpace(rawText)
	if !strings.HasPrefix(trimmed, "/") {
		return false, sdk.PromptResponse{}, nil
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return false, sdk.PromptResponse{}, nil
	}
	cmd := fields[0]
	argStr := strings.TrimSpace(strings.TrimPrefix(trimmed, cmd))

	switch {
	case cmd == "/compact":
		res, err := a.cfg.Backend.Compact(ctx, sess.id, argStr)
		if err != nil {
			return true, sdk.PromptResponse{}, ToRequestError(err)
		}
		msg := "Context compacted."
		if res != nil {
			msg = fmt.Sprintf("Context compacted (epoch %d): %d -> %d tokens (saved %d). %s",
				res.CompactionEpoch, res.TokensBefore, res.TokensAfter, res.TokensSaved, res.Summary)
		}
		_ = sess.emitUpdate(ctx, sdk.UpdateAgentMessageText(msg))
		return true, sdk.PromptResponse{StopReason: sdk.StopReasonEndTurn}, nil

	case cmd == "/fork":
		forkReq := sdk.UnstableForkSessionRequest{
			SessionId: sdk.SessionId(sess.id),
			Cwd:       sess.snapshotRecord().Cwd,
		}
		if argStr != "" {
			forkReq.Meta = makeMeta(map[string]any{"entryId": argStr})
		}
		forkResp, err := a.UnstableForkSession(ctx, forkReq)
		if err != nil {
			return true, sdk.PromptResponse{}, err
		}
		_ = sess.emitUpdate(ctx, sdk.UpdateAgentMessageText(
			fmt.Sprintf("Forked session %s -> %s", sess.id, forkResp.SessionId),
		))
		return true, sdk.PromptResponse{
			StopReason: sdk.StopReasonEndTurn,
			Meta:       makeMeta(map[string]any{"forkedSessionId": string(forkResp.SessionId)}),
		}, nil

	case cmd == "/model":
		if argStr == "" {
			return true, sdk.PromptResponse{}, sdk.NewInvalidParams(map[string]any{
				"error": "usage: /model <model_id>",
			})
		}
		targetModel := strings.Fields(argStr)[0]
		_, err := a.SetSessionConfigOption(ctx, sdk.SetSessionConfigOptionRequest{
			ValueId: &sdk.SetSessionConfigOptionValueId{
				SessionId: sdk.SessionId(sess.id),
				ConfigId:  ConfigIDModel,
				Value:     sdk.SessionConfigValueId(targetModel),
			},
		})
		if err != nil {
			return true, sdk.PromptResponse{}, err
		}
		_ = sess.emitUpdate(ctx, sdk.UpdateAgentMessageText("Switched model to "+sess.snapshotRecord().Model))
		return true, sdk.PromptResponse{StopReason: sdk.StopReasonEndTurn}, nil

	case cmd == "/effort":
		if argStr == "" {
			return true, sdk.PromptResponse{}, sdk.NewInvalidParams(map[string]any{
				"error": "usage: /effort <none|low|medium|high|xhigh|max|ultra>",
			})
		}
		targetLevel := strings.Fields(argStr)[0]
		_, err := a.SetSessionConfigOption(ctx, sdk.SetSessionConfigOptionRequest{
			ValueId: &sdk.SetSessionConfigOptionValueId{
				SessionId: sdk.SessionId(sess.id),
				ConfigId:  ConfigIDThoughtLevel,
				Value:     sdk.SessionConfigValueId(targetLevel),
			},
		})
		if err != nil {
			return true, sdk.PromptResponse{}, err
		}
		_ = sess.emitUpdate(ctx, sdk.UpdateAgentMessageText("Set thought_level to "+string(sess.snapshotRecord().ThoughtLevel)))
		return true, sdk.PromptResponse{StopReason: sdk.StopReasonEndTurn}, nil

	case strings.HasPrefix(cmd, "/mcp:"):
		parts := strings.SplitN(strings.TrimPrefix(cmd, "/mcp:"), ":", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return true, sdk.PromptResponse{}, sdk.NewInvalidParams(map[string]any{
				"error": "usage: /mcp:<server>:<prompt> [args]",
			})
		}
		serverName, promptName := parts[0], parts[1]
		res, err := a.cfg.Backend.InvokeMCPPrompt(ctx, sess.id, serverName, promptName, argStr)
		if err != nil {
			return true, sdk.PromptResponse{}, ToRequestError(err)
		}
		out := ""
		if res != nil {
			out = strings.Join(res.Messages, "\n")
			if out == "" {
				out = res.Description
			}
		}
		if out == "" {
			out = fmt.Sprintf("Invoked MCP prompt %s:%s", serverName, promptName)
		}
		_ = sess.emitUpdate(ctx, sdk.UpdateAgentMessageText(out))
		return true, sdk.PromptResponse{StopReason: sdk.StopReasonEndTurn}, nil

	default:
		return false, sdk.PromptResponse{}, nil
	}
}
