package runner

import (
	"context"
	"errors"
	"net"
	"strings"
)

// Only fixed strings cross this boundary. Do not copy exception text, URLs,
// credentials or subscription contents into hints or diagnostic categories.
type problem struct {
	Code       string `json:"code,omitempty"`
	Category   string `json:"category"`
	Stage      string `json:"stage"`
	Hint       string `json:"hint"`
	DetailCode string `json:"detail_code,omitempty"`
}

func diagnose(err error, operation string) *problem {
	if err == nil || errors.Is(err, context.Canceled) {
		return nil
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "context canceled") {
		return nil
	}
	contains := func(parts ...string) bool {
		for _, part := range parts {
			if strings.Contains(msg, part) {
				return true
			}
		}
		return false
	}
	issue := func(code, category, stage, hint string) *problem {
		return &problem{Code: code, Category: category, Stage: stage, Hint: hint, DetailCode: problemDetail(msg)}
	}
	var dns *net.DNSError
	switch {
	case errors.As(err, &dns) || contains("no such host", "dns:", "dns lookup", "resolve server", "разрешить адрес"):
		return issue("dns", "dns", "Разрешение адреса", "Проверьте доступность сети и настройки DNS.")
	case contains("network is unreachable", "no route to host", "network is down", "нет сети", "нет доступа к интернету"):
		return issue("network", "network", "Доступ к сети", "Проверьте подключение к интернету и повторите попытку.")
	case contains("unauthorized", "authentication failed", "invalid password", "http 401", "ошибка авторизации"):
		return issue("authentication", "authentication", "Авторизация", "Проверьте данные доступа и срок действия подписки.")
	case contains("wintun", "create adapter", "create tun", "open tun", "tun interface", "vpn permission", "разрешение vpn", "разрешение на создание vpn", "vpn-разрешени", "vpnservice"):
		return issue("platform", "platform", "Создание VPN-интерфейса", "Проверьте разрешение на VPN и закройте другие VPN-клиенты.")
	case contains("rule-set", "mmdb", "geoip", "geo lite", "geolite", "правил маршрутизации", "загрузка .conf", "модуль «", "правило final", "нет final"):
		return issue("routing", "routing", "Подготовка маршрутов", "Проверьте источники правил и баз в разделе «Правила».")
	case operation == "subscription":
		return issue("subscription", "subscription", "Загрузка подписки", "Проверьте ссылку и доступность источника.")
	case operation == "update":
		return issue("update", "update", "Обновление приложения", "Повторите проверку позже. Подробности доступны в логах.")
	case contains("выберите сервер", "сервер недоступен", "нет доступных серверов"):
		return issue("select_server", "connection", "Выбор сервера", "Обновите подписку и выберите доступный сервер.")
	case contains("certificate", "сертификат", "tls handshake"):
		return issue("tls", "connection", "Проверка TLS", "Проверьте дату устройства, адрес и сертификат сервера.")
	case errors.Is(err, context.DeadlineExceeded) || contains("deadline exceeded", "timeout", "timed out", "connection refused", "время ожидания", "истекло время"):
		return issue("timeout", "connection", "Соединение с сервером", "Сервер не ответил или отклонил запрос. Повторите попытку позже.")
	case operation == "configuration" || contains("набор правил", "набора правил", "конфиг", "configuration", "compile", "parse options", "invalid config", "профил"):
		return issue("configuration", "configuration", "Проверка настроек", "Проверьте выбранный набор правил и параметры сервера.")
	default:
		return issue("connection", "connection", "Подключение VPN", "Проверьте параметры сервера и откройте логи для уточнения причины.")
	}
}

func addUpdateProblem(body map[string]any, info UpdateInfo) {
	if info.Error != "" {
		if p := diagnose(errors.New(info.Error), "update"); p != nil {
			body["update_problem"] = p
		}
	}
}

func addStatusProblem(body map[string]any, lastError string) {
	if lastError != "" {
		if p := diagnose(errors.New(lastError), "connection"); p != nil {
			body["problem"] = p
		}
	}
}

// Only fixed identifiers are exposed, even when a wrapped error contains secrets.
func problemDetail(msg string) string {
	switch {
	case strings.Contains(msg, "не удалось восстановить предыдущее подключение"):
		return "rollbackFailed"
	case strings.Contains(msg, "предыдущее подключение восстановлено"):
		return "restored"
	case strings.Contains(msg, "набор правил изменился"):
		return "staleProfile"
	case strings.Contains(msg, "перед удалением активного набора"):
		return "activeProfile"
	case strings.Contains(msg, "название должно занимать"):
		return "invalidName"
	case strings.Contains(msg, "эта подписка уже добавлена"):
		return "duplicateSubscription"
	case strings.Contains(msg, "этот сервер уже добавлен"):
		return "duplicateServer"
	case strings.Contains(msg, "не удалось распознать ссылку"):
		return "invalidLink"
	case strings.Contains(msg, "укажите подписку"):
		return "missingSubscription"
	case msg == "подписка не найдена":
		return "unknownSubscription"
	case strings.Contains(msg, "изменилась политика final"):
		return "changedFinal"
	case strings.Contains(msg, "настройки изменились"):
		return "changedSettings"
	}
	return noticeReason(msg)
}
