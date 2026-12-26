package acp

import (
	"fmt"
	"strings"

	sdk "github.com/coder/acp-go-sdk"

	"github.com/peter061112/gag/pkg/config"
	"github.com/peter061112/gag/pkg/spi"
)

// Supported ACP protocol versions.
const (
	ProtocolVersionV1        = sdk.ProtocolVersion(1)
	ProtocolVersionV2Preview = sdk.ProtocolVersion(2)
)

// Canonical session config option IDs.
const (
	ConfigIDMode         sdk.SessionConfigId = "mode"
	ConfigIDModel        sdk.SessionConfigId = "model"
	ConfigIDModelConfig  sdk.SessionConfigId = "model_config"
	ConfigIDThoughtLevel sdk.SessionConfigId = "thought_level"
	ConfigIDSpeed        sdk.SessionConfigId = "speed"
)

// Speed tier values.
const (
	SpeedStandard = "standard"
	SpeedFast     = "fast"
)

// DefaultModelConfigProfiles returns built-in composite model_config profiles.
func DefaultModelConfigProfiles() []ModelConfigProfile {
	return []ModelConfigProfile{
		{
			ID:           "default",
			Name:         "Default",
			Description:  "Balanced general-purpose configuration",
			ThoughtLevel: spi.EffortMedium,
			Speed:        SpeedStandard,
		},
		{
			ID:           "balanced",
			Name:         "Balanced",
			Description:  "Moderate reasoning with standard latency",
			ThoughtLevel: spi.EffortMedium,
			Speed:        SpeedStandard,
		},
		{
			ID:           "reasoning",
			Name:         "Deep Reasoning",
			Description:  "Extended high-effort reasoning configuration",
			ThoughtLevel: spi.EffortHigh,
			Speed:        SpeedStandard,
		},
		{
			ID:           "fast",
			Name:         "Fast",
			Description:  "Low-latency configuration for quick iterations",
			ThoughtLevel: spi.EffortLow,
			Speed:        SpeedFast,
		},
	}
}

// NegotiateProtocolVersion negotiates ACP v1 or ACP v2 Preview capability level.
func NegotiateProtocolVersion(requested sdk.ProtocolVersion) (sdk.ProtocolVersion, bool, error) {
	if requested < ProtocolVersionV1 {
		return 0, false, sdk.NewInvalidParams(map[string]any{
			"error": fmt.Sprintf("unsupported protocolVersion %d", requested),
		})
	}
	if requested >= ProtocolVersionV2Preview {
		return ProtocolVersionV2Preview, true, nil
	}
	return ProtocolVersionV1, false, nil
}

// ComputePromptCapabilities derives ACP PromptCapabilities dynamically from
// the active model's metadata in ModelCatalog.
func ComputePromptCapabilities(catalog *config.ModelCatalog, activeModel string) sdk.PromptCapabilities {
	caps := sdk.PromptCapabilities{
		EmbeddedContext: true,
		Image:           false,
		Audio:           false,
	}
	if catalog == nil {
		return caps
	}
	spec, ok := catalog.Get(activeModel)
	if !ok {
		return caps
	}
	caps.Image = spec.SupportsModality("image")
	caps.Audio = spec.SupportsModality("audio")
	return caps
}

// ParseThoughtLevel maps canonical 7-tier effort levels (none|low|medium|high|xhigh|max|ultra),
// optional "+ultra" modifier, and ACP v1 compatibility aliases into spi.EffortLevel.
func ParseThoughtLevel(raw string) (spi.EffortLevel, bool, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if norm == "" {
		return "", false, fmt.Errorf("%w: empty thought_level", ErrInvalidOption)
	}
	ultra := false
	if strings.HasSuffix(norm, "+ultra") {
		ultra = true
		norm = strings.TrimSuffix(norm, "+ultra")
	}
	switch norm {
	case "off", "disabled":
		norm = string(spi.EffortNone)
	case "minimal":
		norm = string(spi.EffortLow)
	case "normal", "default":
		norm = string(spi.EffortMedium)
	case "extra_high", "extra-high", "very_high", "very-high":
		norm = string(spi.EffortXHigh)
	case "maximum":
		norm = string(spi.EffortMax)
	case "ultrathink":
		norm = string(spi.EffortUltra)
	}
	level, parsedUltra, err := spi.ParseEffort(norm)
	if err != nil {
		return "", false, fmt.Errorf("%w: invalid thought_level %q", ErrInvalidOption, raw)
	}
	return level, ultra || parsedUltra, nil
}

// ParseSpeed validates ACP speed selector values.
func ParseSpeed(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case SpeedStandard, "normal", "default":
		return SpeedStandard, nil
	case SpeedFast, "turbo":
		return SpeedFast, nil
	default:
		return "", fmt.Errorf("%w: unsupported speed %q", ErrInvalidOption, raw)
	}
}

// BuildSessionModeState constructs ACP SessionModeState aligned with all 5
// canonical permission modes.
func BuildSessionModeState(current spi.PermissionMode) *sdk.SessionModeState {
	if !current.Valid() {
		current = spi.PermissionWorkspaceWrite
	}
	desc := func(s string) *string { return sdk.Ptr(s) }
	return &sdk.SessionModeState{
		CurrentModeId: sdk.SessionModeId(current),
		AvailableModes: []sdk.SessionMode{
			{Id: sdk.SessionModeId(spi.PermissionReadOnly), Name: "Read Only", Description: desc("Inspect files without modifications (alias: ask)")},
			{Id: sdk.SessionModeId(spi.PermissionPlan), Name: "Plan", Description: desc("Design and plan changes before editing (alias: architect)")},
			{Id: sdk.SessionModeId(spi.PermissionWorkspaceWrite), Name: "Workspace Write", Description: desc("Edit files inside workspace with approval (alias: code)")},
			{Id: sdk.SessionModeId(spi.PermissionAuto), Name: "Auto", Description: desc("Policy-classified automatic approval")},
			{Id: sdk.SessionModeId(spi.PermissionDangerFullAccess), Name: "Full Access", Description: desc("Unrestricted workspace and command access")},
		},
	}
}

// BuildConfigOptions builds all 5 canonical ACP session config option selectors:
// mode, model, model_config, thought_level, and speed.
func BuildConfigOptions(sess *SessionRecord, catalog *config.ModelCatalog, profiles []ModelConfigProfile) []sdk.SessionConfigOption {
	if sess == nil {
		return nil
	}
	if len(profiles) == 0 {
		profiles = DefaultModelConfigProfiles()
	}

	modeCat := sdk.SessionConfigOptionCategoryMode
	modelCat := sdk.SessionConfigOptionCategoryModel
	modelCfgCat := sdk.SessionConfigOptionCategoryModelConfig
	thoughtCat := sdk.SessionConfigOptionCategoryThoughtLevel
	speedCat := sdk.SessionConfigOptionCategorySpeed

	modeOpts := sdk.SessionConfigSelectOptionsUngrouped{
		{Value: sdk.SessionConfigValueId(spi.PermissionReadOnly), Name: "Read Only"},
		{Value: sdk.SessionConfigValueId(spi.PermissionPlan), Name: "Plan"},
		{Value: sdk.SessionConfigValueId(spi.PermissionWorkspaceWrite), Name: "Workspace Write"},
		{Value: sdk.SessionConfigValueId(spi.PermissionAuto), Name: "Auto"},
		{Value: sdk.SessionConfigValueId(spi.PermissionDangerFullAccess), Name: "Full Access"},
	}

	var modelOpts sdk.SessionConfigSelectOptionsUngrouped
	if catalog != nil {
		for _, spec := range catalog.List() {
			modelOpts = append(modelOpts, sdk.SessionConfigSelectOption{
				Value: sdk.SessionConfigValueId(spec.ID),
				Name:  spec.ID,
			})
		}
	}
	if len(modelOpts) == 0 && sess.Model != "" {
		modelOpts = append(modelOpts, sdk.SessionConfigSelectOption{
			Value: sdk.SessionConfigValueId(sess.Model),
			Name:  sess.Model,
		})
	}

	profileOpts := make(sdk.SessionConfigSelectOptionsUngrouped, 0, len(profiles))
	for _, p := range profiles {
		var desc *string
		if p.Description != "" {
			desc = sdk.Ptr(p.Description)
		}
		profileOpts = append(profileOpts, sdk.SessionConfigSelectOption{
			Value:       sdk.SessionConfigValueId(p.ID),
			Name:        p.Name,
			Description: desc,
		})
	}

	thoughtOpts := sdk.SessionConfigSelectOptionsUngrouped{
		{Value: sdk.SessionConfigValueId(spi.EffortNone), Name: "None"},
		{Value: sdk.SessionConfigValueId(spi.EffortLow), Name: "Low"},
		{Value: sdk.SessionConfigValueId(spi.EffortMedium), Name: "Medium"},
		{Value: sdk.SessionConfigValueId(spi.EffortHigh), Name: "High"},
		{Value: sdk.SessionConfigValueId(spi.EffortXHigh), Name: "XHigh"},
		{Value: sdk.SessionConfigValueId(spi.EffortMax), Name: "Max"},
		{Value: sdk.SessionConfigValueId(spi.EffortUltra), Name: "Ultra"},
	}

	speedOpts := sdk.SessionConfigSelectOptionsUngrouped{
		{Value: sdk.SessionConfigValueId(SpeedStandard), Name: "Standard"},
		{Value: sdk.SessionConfigValueId(SpeedFast), Name: "Fast"},
	}

	curMode := sess.Mode
	if !curMode.Valid() {
		curMode = spi.PermissionWorkspaceWrite
	}
	curThought := sess.ThoughtLevel
	if !curThought.Valid() {
		curThought = spi.EffortMedium
	}
	curSpeed := sess.Speed
	if curSpeed == "" {
		curSpeed = SpeedStandard
	}
	curProfile := sess.ModelConfig
	if curProfile == "" {
		curProfile = "default"
	}

	return []sdk.SessionConfigOption{
		{
			Select: &sdk.SessionConfigOptionSelect{
				Id:           ConfigIDMode,
				Name:         "Permission Mode",
				Category:     &modeCat,
				CurrentValue: sdk.SessionConfigValueId(curMode),
				Options:      sdk.SessionConfigSelectOptions{Ungrouped: &modeOpts},
				Type:         "select",
			},
		},
		{
			Select: &sdk.SessionConfigOptionSelect{
				Id:           ConfigIDModel,
				Name:         "Model",
				Category:     &modelCat,
				CurrentValue: sdk.SessionConfigValueId(sess.Model),
				Options:      sdk.SessionConfigSelectOptions{Ungrouped: &modelOpts},
				Type:         "select",
			},
		},
		{
			Select: &sdk.SessionConfigOptionSelect{
				Id:           ConfigIDModelConfig,
				Name:         "Model Config",
				Category:     &modelCfgCat,
				CurrentValue: sdk.SessionConfigValueId(curProfile),
				Options:      sdk.SessionConfigSelectOptions{Ungrouped: &profileOpts},
				Type:         "select",
			},
		},
		{
			Select: &sdk.SessionConfigOptionSelect{
				Id:           ConfigIDThoughtLevel,
				Name:         "Thought Level",
				Category:     &thoughtCat,
				CurrentValue: sdk.SessionConfigValueId(curThought),
				Options:      sdk.SessionConfigSelectOptions{Ungrouped: &thoughtOpts},
				Type:         "select",
			},
		},
		{
			Select: &sdk.SessionConfigOptionSelect{
				Id:           ConfigIDSpeed,
				Name:         "Speed",
				Category:     &speedCat,
				CurrentValue: sdk.SessionConfigValueId(curSpeed),
				Options:      sdk.SessionConfigSelectOptions{Ungrouped: &speedOpts},
				Type:         "select",
			},
		},
	}
}

// ValidateConfigOption builds a SessionConfigPatch for a single option update.
// Returns *sdk.RequestError (-32602) on unsupported or invalid values.
func ValidateConfigOption(
	configID sdk.SessionConfigId,
	rawValue string,
	catalog *config.ModelCatalog,
	profiles []ModelConfigProfile,
) (SessionConfigPatch, bool, *sdk.RequestError) {
	if len(profiles) == 0 {
		profiles = DefaultModelConfigProfiles()
	}
	var patch SessionConfigPatch
	modeChanged := false

	switch configID {
	case ConfigIDMode:
		m, err := spi.ParsePermissionMode(rawValue)
		if err != nil {
			return patch, false, sdk.NewInvalidParams(map[string]any{"configId": configID, "error": err.Error()})
		}
		patch.Mode = &m
		modeChanged = true
	case ConfigIDModel:
		trimmed := strings.TrimSpace(rawValue)
		if trimmed == "" {
			return patch, false, sdk.NewInvalidParams(map[string]any{"configId": configID, "error": "empty model"})
		}
		if catalog != nil {
			canonical, ok := catalog.ResolveCanonicalID(trimmed)
			if !ok {
				return patch, false, sdk.NewInvalidParams(map[string]any{
					"configId": configID,
					"error":    fmt.Sprintf("unsupported model %q", rawValue),
				})
			}
			trimmed = canonical
		}
		patch.Model = &trimmed
	case ConfigIDModelConfig:
		trimmed := strings.TrimSpace(rawValue)
		var matched *ModelConfigProfile
		for i := range profiles {
			if strings.EqualFold(profiles[i].ID, trimmed) {
				matched = &profiles[i]
				break
			}
		}
		if matched == nil {
			return patch, false, sdk.NewInvalidParams(map[string]any{
				"configId": configID,
				"error":    fmt.Sprintf("unknown model_config %q", rawValue),
			})
		}
		id := matched.ID
		patch.ModelConfig = &id
		if matched.Model != "" {
			m := matched.Model
			patch.Model = &m
		}
		if matched.ThoughtLevel.Valid() {
			tl := matched.ThoughtLevel
			patch.ThoughtLevel = &tl
		}
		if matched.Speed != "" {
			sp := matched.Speed
			patch.Speed = &sp
		}
	case ConfigIDThoughtLevel:
		level, ultra, err := ParseThoughtLevel(rawValue)
		if err != nil {
			return patch, false, sdk.NewInvalidParams(map[string]any{"configId": configID, "error": err.Error()})
		}
		patch.ThoughtLevel = &level
		patch.UltraConcurrent = &ultra
	case ConfigIDSpeed:
		sp, err := ParseSpeed(rawValue)
		if err != nil {
			return patch, false, sdk.NewInvalidParams(map[string]any{"configId": configID, "error": err.Error()})
		}
		patch.Speed = &sp
	default:
		return patch, false, sdk.NewInvalidParams(map[string]any{
			"configId": configID,
			"error":    fmt.Sprintf("unknown configId %q", configID),
		})
	}
	return patch, modeChanged, nil
}

// ApplyInitialConfigOptions validates and merges InitialSessionConfigOption entries
// per ACP spec: duplicate configId or malformed entries fail with -32602;
// unknown configId or disallowed value is gracefully ignored.
func ApplyInitialConfigOptions(
	opts []sdk.InitialSessionConfigOption,
	catalog *config.ModelCatalog,
	profiles []ModelConfigProfile,
) (SessionConfigPatch, *sdk.RequestError) {
	var merged SessionConfigPatch
	if len(opts) == 0 {
		return merged, nil
	}
	seen := make(map[sdk.SessionConfigId]struct{}, len(opts))
	for _, item := range opts {
		var cid sdk.SessionConfigId
		var val string
		var isBool bool
		switch {
		case item.ValueId != nil:
			cid = item.ValueId.ConfigId
			val = string(item.ValueId.Value)
		case item.Boolean != nil:
			cid = item.Boolean.ConfigId
			isBool = true
		default:
			return merged, sdk.NewInvalidParams(map[string]any{"error": "malformed initial config option"})
		}
		if strings.TrimSpace(string(cid)) == "" {
			return merged, sdk.NewInvalidParams(map[string]any{"error": "empty configId in initial config options"})
		}
		if _, dup := seen[cid]; dup {
			return merged, sdk.NewInvalidParams(map[string]any{
				"error":    fmt.Sprintf("duplicate configId %q in initial config options", cid),
				"configId": cid,
			})
		}
		seen[cid] = struct{}{}
		if isBool {
			// None of our 5 standard options are boolean; per ACP spec ignore mismatched type on initial options.
			continue
		}
		patch, _, reqErr := ValidateConfigOption(cid, val, catalog, profiles)
		if reqErr != nil {
			// Per ACP spec for InitialSessionConfigOption, unknown configId or disallowed value is ignored.
			continue
		}
		mergeConfigPatch(&merged, patch)
	}
	return merged, nil
}

func mergeConfigPatch(dst *SessionConfigPatch, src SessionConfigPatch) {
	if src.Mode != nil {
		v := *src.Mode
		dst.Mode = &v
	}
	if src.Model != nil {
		v := *src.Model
		dst.Model = &v
	}
	if src.ModelConfig != nil {
		v := *src.ModelConfig
		dst.ModelConfig = &v
	}
	if src.ThoughtLevel != nil {
		v := *src.ThoughtLevel
		dst.ThoughtLevel = &v
	}
	if src.UltraConcurrent != nil {
		v := *src.UltraConcurrent
		dst.UltraConcurrent = &v
	}
	if src.Speed != nil {
		v := *src.Speed
		dst.Speed = &v
	}
	if src.ConcurrencyMode != nil {
		v := *src.ConcurrencyMode
		dst.ConcurrencyMode = &v
	}
	if src.Title != nil {
		v := *src.Title
		dst.Title = &v
	}
}
