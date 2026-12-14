package runner

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

var errMixedSources = errors.New("нельзя менять весь список и отдельный источник одновременно")

// A source can exist without any visible nodes (offline, duplicate or invalid
// legacy URI). Delete by the saved value's key, never by display name or index.
type sourceRow struct {
	Key      string `json:"key"`
	Name     string `json:"name"`
	SourceID string `json:"source_id"`
	NodeID   string `json:"node_id,omitempty"`
}

func sourceRows(cfg UserConfig) []sourceRow {
	rows := make([]sourceRow, 0, len(cfg.SubscriptionURLs)+len(cfg.ManualNodeURIs))
	for i, raw := range cfg.SubscriptionURLs {
		rows = append(rows, sourceRow{Key: sourceKey("subscription", raw), Name: deriveSubscriptionGroupName("", raw, i+1), SourceID: subscriptionSourceID(raw)})
	}
	for i, raw := range cfg.ManualNodeURIs {
		row := sourceRow{Key: sourceKey("manual", raw), SourceID: manualSourceID, Name: fmt.Sprintf("Сервер %d", i+1)}
		if n, err := subparser.ParseNodeURI(raw); err == nil {
			row.NodeID = n.ID
			if n.Name != "" {
				row.Name = n.Name
			}
		}
		rows = append(rows, row)
	}
	return rows
}

type sourceEdit struct {
	Rename string  `json:"rename,omitempty"`
	Name   *string `json:"name,omitempty"`
	Add    string  `json:"add,omitempty"`
	Remove string  `json:"remove,omitempty"`
}

// Applied to a clone of the latest settings under opMu, including on a retry
// after HTTP consent or confirmation to disconnect the active node.
func (e sourceEdit) apply(cfg *UserConfig) error {
	if e.Rename != "" || e.Name != nil {
		if e.Add != "" || e.Remove != "" || e.Name == nil || e.Rename == "" {
			return errMixedSources
		}
		name := strings.TrimSpace(*e.Name)
		if utf8.RuneCountInString(name) > 80 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			return errors.New("название должно занимать одну строку до 80 символов")
		}
		for _, raw := range cfg.SubscriptionURLs {
			if sourceKey("subscription", raw) != e.Rename {
				continue
			}
			id := subscriptionSourceID(raw)
			if name == "" {
				delete(cfg.SubscriptionNames, id)
			} else {
				if cfg.SubscriptionNames == nil {
					cfg.SubscriptionNames = make(map[string]string)
				}
				cfg.SubscriptionNames[id] = name
			}
			return nil
		}
		return errors.New("подписка не найдена")
	}
	if e.Remove != "" {
		if e.Add != "" {
			return errMixedSources
		}
		for i, raw := range cfg.SubscriptionURLs {
			if sourceKey("subscription", raw) == e.Remove {
				cfg.SubscriptionURLs = slices.Delete(cfg.SubscriptionURLs, i, i+1)
				return nil
			}
		}
		for i, raw := range cfg.ManualNodeURIs {
			if sourceKey("manual", raw) == e.Remove {
				cfg.ManualNodeURIs = slices.Delete(cfg.ManualNodeURIs, i, i+1)
				return nil
			}
		}
		return errors.New("источник уже удалён. Обновите список")
	}
	raw := strings.TrimSpace(e.Add)
	if raw == "" || strings.ContainsAny(raw, "\r\n") {
		return errors.New("вставьте одну ссылку на подписку или сервер")
	}
	if isSubscriptionURL(raw) {
		for _, u := range cfg.SubscriptionURLs {
			if strings.TrimSpace(u) == raw {
				return errors.New("эта подписка уже добавлена")
			}
		}
		// saveConfig checks the URL and obtains HTTP consent before saving.
		cfg.SubscriptionURLs = append(cfg.SubscriptionURLs, raw)
		return nil
	}
	n, err := subparser.ParseNodeURI(raw)
	if err != nil || n.Server == "" || n.Port == 0 {
		return errors.New("не удалось распознать ссылку. Проверьте адрес подписки или сервера")
	}
	if configuredSources(*cfg).manualIDs[n.ID] {
		return errors.New("этот сервер уже добавлен")
	}
	cfg.ManualNodeURIs = append(cfg.ManualNodeURIs, raw)
	return nil
}

func isSubscriptionURL(raw string) bool {
	scheme, _, _ := strings.Cut(raw, "://")
	return strings.EqualFold(scheme, "https") || strings.EqualFold(scheme, "http")
}
