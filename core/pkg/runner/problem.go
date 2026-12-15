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
	Code     string `json:"code,omitempty"`
	Category string `json:"category"`
	Stage    string `json:"stage"`
	Hint     string `json:"hint"`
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
	var dns *net.DNSError
	switch {
	case errors.As(err, &dns) || contains("no such host", "dns:", "dns lookup", "resolve server", "разрешить адрес"):
		return &problem{"dns", "dns", "Разрешение адреса", "Проверьте доступность сети и настройки DNS."}
	case contains("network is unreachable", "no route to host", "network is down", "нет сети", "нет доступа к интернету"):
		return &problem{"network", "network", "Доступ к сети", "Проверьте подключение к интернету и повторите попытку."}
	case contains("unauthorized", "authentication failed", "invalid password", "http 401", "ошибка авторизации"):
		return &problem{"authentication", "authentication", "Авторизация", "Проверьте данные доступа и срок действия подписки."}
	case contains("wintun", "create adapter", "create tun", "open tun", "tun interface", "vpn permission", "разрешение vpn", "разрешение на создание vpn", "vpn-разрешени", "vpnservice"):
		return &problem{"platform", "platform", "Создание VPN-интерфейса", "Проверьте разрешение на VPN и закройте другие VPN-клиенты."}
	case contains("rule-set", "mmdb", "geoip", "geo lite", "geolite", "правил маршрутизации", "загрузка .conf", "модуль «", "правило final", "нет final"):
		return &problem{"routing", "routing", "Подготовка маршрутов", "Проверьте источники правил и баз в разделе «Правила»."}
	case operation == "subscription":
		return &problem{"subscription", "subscription", "Загрузка подписки", "Проверьте ссылку и доступность источника."}
	case operation == "update":
		return &problem{"update", "update", "Обновление приложения", "Повторите проверку позже. Подробности доступны в логах."}
	case contains("выберите сервер", "сервер недоступен", "нет доступных серверов"):
		return &problem{"select_server", "connection", "Выбор сервера", "Обновите подписку и выберите доступный сервер."}
	case contains("certificate", "сертификат", "tls handshake"):
		return &problem{"tls", "connection", "Проверка TLS", "Проверьте дату устройства, адрес и сертификат сервера."}
	case errors.Is(err, context.DeadlineExceeded) || contains("deadline exceeded", "timeout", "timed out", "connection refused", "время ожидания", "истекло время"):
		return &problem{"timeout", "connection", "Соединение с сервером", "Сервер не ответил или отклонил запрос. Повторите попытку позже."}
	case operation == "configuration" || contains("набор правил", "набора правил", "конфиг", "configuration", "compile", "parse options", "invalid config", "профил"):
		return &problem{"configuration", "configuration", "Проверка настроек", "Проверьте выбранный набор правил и параметры сервера."}
	default:
		return &problem{"connection", "connection", "Подключение VPN", "Проверьте параметры сервера и откройте логи для уточнения причины."}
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
