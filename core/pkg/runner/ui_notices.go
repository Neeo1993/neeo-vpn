package runner

import "strings"

// Codes are additive. Older clients and imported profiles keep the original
// result, diagnostics and warnings. Never pass exception text as a parameter.
type uiNotice struct {
	Code   string `json:"code"`
	Value  string `json:"value,omitempty"`
	Count  string `json:"count,omitempty"`
	Reason string `json:"reason,omitempty"`
}

const (
	resultChecked  = "checked"
	resultNotes    = "notes"
	resultWarnings = "warnings"
	resultPending  = "pending"
	resultKept     = "kept"
	resultFailed   = "failed"
)

func (p ConfigProfile) uiResultCode() string {
	if p.ResultCode != "" {
		return p.ResultCode
	}
	// Profiles written before result_code.
	switch p.Result {
	case "Проверено":
		return resultChecked
	case "Проверено. Есть примечания в редакторе":
		return resultNotes
	case "Проверено с предупреждениями":
		return resultWarnings
	case "Оставлена текущая версия":
		return resultKept
	}
	if strings.HasPrefix(p.Result, "Обновление не применено") {
		return resultFailed
	}
	if p.PendingID != "" && strings.HasPrefix(p.Result, "FINAL ") {
		return resultPending
	}
	return ""
}

func noticeReason(message string) string {
	message = strings.ToLower(message)
	switch {
	case strings.Contains(message, "истекло время загрузки"):
		return "timeout"
	case strings.Contains(message, "не удалось получить ответ от источника"):
		return "unavailable"
	case strings.Contains(message, "часть файла"):
		return "partial"
	case strings.Contains(message, "некорректный адрес"):
		return "invalidAddress"
	case strings.Contains(message, "ошибка чтения ответа"):
		return "readError"
	case strings.Contains(message, "превышает допустимый размер"):
		return "tooLarge"
	case strings.Contains(message, "исчезло ранее заданное правило final"):
		return "lostFinal"
	case strings.Contains(message, "no valid proxy nodes"):
		return "noNodes"
	}
	return ""
}

// Existing compiler, parser and disk formats expose []string. Translate known
// formats at the API boundary, preserving order and unknown technical details.
func warningMessages(warnings []string) []uiNotice {
	if len(warnings) == 0 {
		return nil
	}
	out := make([]uiNotice, len(warnings))
	for i, w := range warnings {
		n := &out[i]
		n.Reason = noticeReason(w)
		switch {
		case strings.HasPrefix(w, "Модуль «"):
			name, tail, ok := strings.Cut(strings.TrimPrefix(w, "Модуль «"), "»")
			if ok {
				n.Value = name
				if strings.Contains(tail, "Применена сохранённая копия") {
					n.Code = "moduleCached"
				} else if strings.Contains(tail, "пропущен") {
					n.Code = "moduleSkipped"
				}
			}
		case strings.HasPrefix(w, "Country") && strings.Contains(w, ". Используется сохранённая база."):
			n.Code = "databaseCached"
			n.Value, _, _ = strings.Cut(w, ". Используется")
		case strings.HasPrefix(w, "RULE-SET "):
			key, count, ok := strings.Cut(strings.TrimPrefix(w, "RULE-SET "), ": пропущено неподдерживаемых директив — ")
			if ok {
				n.Code, n.Value, n.Count = "unsupported", key, count
			} else if key, _, ok := strings.Cut(key, ". Используется сохранённый список."); ok {
				n.Code, n.Value = "listCached", key
			}
		case strings.HasPrefix(w, "Подписка "):
			index, detail, ok := strings.Cut(strings.TrimPrefix(w, "Подписка "), ". ")
			if ok {
				n.Code, n.Value = "subscription", index
				if len(detail) == len("HTTP 500") && strings.HasPrefix(detail, "HTTP ") {
					n.Count = detail
				}
			}
		case strings.HasPrefix(w, "Не поддерживается DNS-сервер №"):
			n.Code = "dnsServer"
			n.Value, _, _ = strings.Cut(strings.TrimPrefix(w, "Не поддерживается DNS-сервер №"), ". ")
		case strings.HasPrefix(w, "private-ip-answer=false"):
			n.Code = "privateIP"
		case strings.HasPrefix(w, "dns-fallback-system "):
			n.Code = "dnsFallback"
		case strings.HasPrefix(w, "Модификатор dns-failed"):
			n.Code = "dnsFailed"
			_, n.Value, _ = strings.Cut(w, "FINAL ")
		case strings.HasPrefix(w, "WireGuard пока не поддерживается"):
			n.Code = "wireguard"
			_, n.Count, _ = strings.Cut(strings.TrimSuffix(w, "."), "— ")
		case strings.HasPrefix(w, "Строка "):
			n.Code = "ruleLine"
			n.Value, _, _ = strings.Cut(strings.TrimPrefix(w, "Строка "), ". ")
		case strings.HasPrefix(w, "user_config.json повреждён"):
			n.Code = "corrupt"
		}
	}
	return out
}
