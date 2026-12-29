package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type notifyEvent struct {
	Domain  Domain
	OldIP   string
	NewIP   string
	Created bool
}

func (e notifyEvent) telegramHTML() string {
	host, _ := os.Hostname()
	if host == "" {
		host = "ddns-panel"
	}
	title := "DDNS 记录已更新"
	change := fmt.Sprintf("<code>%s</code> → <code>%s</code>", html.EscapeString(e.OldIP), html.EscapeString(e.NewIP))
	if e.Created {
		title = "DDNS 记录已创建"
		change = fmt.Sprintf("<code>%s</code>", html.EscapeString(e.NewIP))
	}
	return fmt.Sprintf(
		"🚀 <b>%s</b>\n\n域名：<code>%s</code>（%s）\nIP：%s\n来源：%s\n节点：<code>%s</code>\n时间：%s",
		title,
		html.EscapeString(e.Domain.RecordName),
		html.EscapeString(e.Domain.RecordType),
		change,
		html.EscapeString(e.Domain.SourceText()),
		html.EscapeString(host),
		time.Now().Format("2006-01-02 15:04:05"),
	)
}

func sendTelegram(ctx context.Context, token, chatID, text string) error {
	if strings.TrimSpace(token) == "" || strings.TrimSpace(chatID) == "" {
		return fmt.Errorf("请先填写 Bot Token 和 Chat ID")
	}
	payload, err := json.Marshal(map[string]any{
		"chat_id":                  strings.TrimSpace(chatID),
		"text":                     text,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.telegram.org/bot"+token+"/sendMessage", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ddns-panel/"+Version)
	client := &http.Client{Timeout: 12 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("无法连接 Telegram: %s", shortNetError(err))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	var result struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	_ = json.Unmarshal(body, &result)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || !result.OK {
		if result.Description != "" {
			return fmt.Errorf("Telegram 返回错误: %s", result.Description)
		}
		return fmt.Errorf("Telegram 请求失败 (HTTP %d)", resp.StatusCode)
	}
	return nil
}

func dispatchNotifications(setting Setting, events []notifyEvent) {
	chats := telegramChatIDs(setting)
	if len(events) == 0 || len(chats) == 0 || strings.TrimSpace(setting.TelegramBotToken) == "" {
		return
	}
	token := setting.TelegramBotToken
	go func() {
		for _, chatID := range chats {
			for _, event := range events {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				err := sendTelegram(ctx, token, chatID, event.telegramHTML())
				cancel()
				if err != nil {
					addLog("ERROR", "[%s] Telegram 通知发送到 %s 失败: %v", event.Domain.RecordName, chatID, err)
				}
			}
		}
	}()
}

// telegramChatIDs 返回已配置的全部 Chat ID（逗号分隔，非法配置视为未配置）。
func telegramChatIDs(setting Setting) []string {
	ids, err := parseTelegramChatIDs(setting.TelegramChatID)
	if err != nil {
		return nil
	}
	return ids
}

const (
	telegramPollTimeout  = 25 * time.Second
	telegramReplyTimeout = 15 * time.Second
	telegramIPTimeout    = 12 * time.Second
	telegramIdleWait     = 10 * time.Second
	telegramRetryBase    = 2 * time.Second
	telegramRetryMax     = 60 * time.Second
)

type telegramUpdate struct {
	UpdateID int64            `json:"update_id"`
	Message  *telegramMessage `json:"message"`
}

type telegramMessage struct {
	MessageID int64         `json:"message_id"`
	From      *telegramUser `json:"from"`
	Chat      telegramChat  `json:"chat"`
	Text      string        `json:"text"`
}

type telegramUser struct {
	ID    int64 `json:"id"`
	IsBot bool  `json:"is_bot"`
}

type telegramChat struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
}

type telegramAPIError struct {
	Code        int
	Description string
	RetryAfter  int
}

func (e *telegramAPIError) Error() string {
	if e.Description != "" {
		return e.Description
	}
	return fmt.Sprintf("HTTP %d", e.Code)
}

type telegramBot struct {
	client  *http.Client
	token   string
	offset  int64
	lastErr string
}

func newTelegramBot() *telegramBot {
	return &telegramBot{client: &http.Client{Timeout: telegramPollTimeout + 15*time.Second}}
}

// runTelegramBot 通过 getUpdates 长轮询接收私聊/群聊指令，随应用 ctx 退出。
// Token 或 Chat ID 为空时静默等待，配置变更后下一轮自动生效。
func runTelegramBot(ctx context.Context) {
	bot := newTelegramBot()
	backoff := telegramRetryBase
	for ctx.Err() == nil {
		setting, err := loadSetting()
		if err != nil {
			if !waitCtx(ctx, 5*time.Second) {
				return
			}
			continue
		}
		token := strings.TrimSpace(setting.TelegramBotToken)
		if token == "" {
			bot.token, bot.offset, bot.lastErr = "", 0, ""
			if !waitCtx(ctx, telegramIdleWait) {
				return
			}
			continue
		}
		if token != bot.token {
			bot.token, bot.offset, bot.lastErr = token, 0, ""
		} else {
			bot.offset = setting.TelegramOffset
		}

		updates, err := bot.getUpdates(ctx, token)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			msg := describeTelegramError(err)
			if msg != bot.lastErr {
				addLog("WARN", "Telegram 指令轮询异常: %s", msg)
				bot.lastErr = msg
			}
			wait := backoff
			var apiErr *telegramAPIError
			if errors.As(err, &apiErr) && apiErr.RetryAfter > 0 {
				wait = time.Duration(apiErr.RetryAfter) * time.Second
			}
			if !waitCtx(ctx, wait) {
				return
			}
			if backoff < telegramRetryMax {
				backoff *= 2
			}
			continue
		}
		if backoff != telegramRetryBase {
			backoff = telegramRetryBase
		}
		if bot.lastErr != "" {
			addLog("INFO", "Telegram 指令轮询已恢复")
			bot.lastErr = ""
		}

		for _, update := range updates {
			bot.handleUpdate(ctx, setting, update)
			bot.offset = update.UpdateID + 1
			if err := updateSetting(setting.ID, map[string]any{"telegram_offset": bot.offset}); err != nil {
				addLog("WARN", "保存 Telegram 更新偏移失败: %v", err)
			}
		}
	}
}

func (b *telegramBot) getUpdates(ctx context.Context, token string) ([]telegramUpdate, error) {
	payload := map[string]any{
		"offset":          b.offset,
		"timeout":         int(telegramPollTimeout.Seconds()),
		"allowed_updates": []string{"message"},
	}
	var result struct {
		Updates []telegramUpdate
	}
	if err := telegramPost(ctx, b.client, token, "getUpdates", payload, &result.Updates); err != nil {
		return nil, err
	}
	return result.Updates, nil
}

func (b *telegramBot) handleUpdate(ctx context.Context, setting Setting, update telegramUpdate) {
	msg := update.Message
	if msg == nil || msg.From == nil || msg.From.IsBot {
		return
	}
	cmd, args, ok := parseBotCommand(msg.Text)
	if !ok {
		return
	}
	chatID := strconv.FormatInt(msg.Chat.ID, 10)
	if !slices.Contains(telegramChatIDs(setting), chatID) {
		logIgnoredTelegramChat(msg.Chat.ID, msg.Chat.Type, cmd)
		return
	}
	reply := telegramReply(ctx, cmd, args)
	sendCtx, cancel := context.WithTimeout(ctx, telegramReplyTimeout)
	defer cancel()
	if err := sendTelegram(sendCtx, setting.TelegramBotToken, chatID, reply); err != nil {
		addLog("ERROR", "Telegram 指令 /%s 回复失败: %s", cmd, truncateText(err.Error(), 200))
		return
	}
	addLog("INFO", "Telegram 指令 /%s 已回复", cmd)
}

var ignoredTelegramChats sync.Map // chat_id -> time.Time，同一会话每小时最多提示一次

func logIgnoredTelegramChat(chatID int64, chatType, cmd string) {
	now := time.Now()
	if last, ok := ignoredTelegramChats.Load(chatID); ok {
		if t, ok := last.(time.Time); ok && now.Sub(t) < time.Hour {
			return
		}
	}
	ignoredTelegramChats.Store(chatID, now)
	kind := "会话"
	switch chatType {
	case "private":
		kind = "私聊"
	case "group", "supergroup":
		kind = "群组"
	case "channel":
		kind = "频道"
	}
	addLog("WARN", "收到来自未授权%s的指令 /%s（chat_id=%d），已忽略；如需启用请把该 chat_id 填入「系统设置 → Telegram 通知」的 Chat ID", kind, cmd, chatID)
}

func telegramReply(ctx context.Context, cmd string, args []string) string {
	switch cmd {
	case "ip":
		family, err := parseIPFamilyArg(args)
		if err != nil {
			return "用法：/ip、/ip a（仅 IPv4）或 /ip aaaa（仅 IPv6）"
		}
		ipCtx, cancel := context.WithTimeout(ctx, telegramIPTimeout)
		defer cancel()
		return buildIPReply(ipCtx, family, fetchPublicIP, hostnameOr(), time.Now())
	case "start", "help":
		return telegramHelpText()
	default:
		return "未知指令：/" + truncateText(cmd, 32) + "\n发送 /help 查看可用指令。"
	}
}

func telegramHelpText() string {
	return "🤖 <b>DDNS Panel 指令</b>\n\n" +
		"/ip — 查询服务器公网 IPv4 与 IPv6\n" +
		"/ip a — 仅查询 IPv4\n" +
		"/ip aaaa — 仅查询 IPv6\n" +
		"/help — 显示本帮助"
}

// parseBotCommand 解析以 / 开头的指令，支持 "/ip@BotName a" 形式。
func parseBotCommand(text string) (string, []string, bool) {
	fields := strings.Fields(strings.TrimSpace(text))
	if len(fields) == 0 || !strings.HasPrefix(fields[0], "/") {
		return "", nil, false
	}
	head := strings.TrimPrefix(fields[0], "/")
	if at := strings.IndexByte(head, '@'); at >= 0 {
		head = head[:at]
	}
	head = strings.ToLower(strings.TrimSpace(head))
	if head == "" || len(head) > 32 {
		return "", nil, false
	}
	for _, r := range head {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
			return "", nil, false
		}
	}
	args := fields[1:]
	if len(args) > 4 {
		args = args[:4]
	}
	return head, args, true
}

func parseIPFamilyArg(args []string) (string, error) {
	if len(args) == 0 {
		return "", nil
	}
	if len(args) > 1 {
		return "", fmt.Errorf("参数过多")
	}
	switch strings.ToLower(args[0]) {
	case "a", "v4", "ipv4":
		return "A", nil
	case "aaaa", "v6", "ipv6":
		return "AAAA", nil
	default:
		return "", fmt.Errorf("不支持的协议族 %q", args[0])
	}
}

type ipQueryResult struct {
	ip  string
	err error
}

type ipFetchFunc func(ctx context.Context, recordType string) (string, error)

func fetchPublicIPs(ctx context.Context, families []string, fetch ipFetchFunc) map[string]ipQueryResult {
	out := make(map[string]ipQueryResult, len(families))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, family := range families {
		wg.Add(1)
		go func(family string) {
			defer wg.Done()
			ip, err := fetch(ctx, family)
			mu.Lock()
			out[family] = ipQueryResult{ip: ip, err: err}
			mu.Unlock()
		}(family)
	}
	wg.Wait()
	return out
}

func buildIPReply(ctx context.Context, family string, fetch ipFetchFunc, host string, now time.Time) string {
	families := []string{"A", "AAAA"}
	switch family {
	case "A":
		families = []string{"A"}
	case "AAAA":
		families = []string{"AAAA"}
	}
	results := fetchPublicIPs(ctx, families, fetch)
	lines := []string{"🌐 <b>DDNS Panel · IP 查询</b>", ""}
	for _, fam := range families {
		label := "公网 IPv4"
		if fam == "AAAA" {
			label = "公网 IPv6"
		}
		res := results[fam]
		if res.err == nil && res.ip != "" {
			lines = append(lines, fmt.Sprintf("%s：<code>%s</code>", label, html.EscapeString(res.ip)))
			continue
		}
		reason := "暂时无法获取，请稍后重试"
		if fam == "AAAA" && family == "" {
			reason = "未获取到（服务器可能没有 IPv6 出口，可发送 /ip aaaa 查看详情）"
		} else if res.err != nil {
			reason = truncateText(res.err.Error(), 120)
		}
		lines = append(lines, fmt.Sprintf("%s：%s", label, html.EscapeString(reason)))
	}
	lines = append(lines,
		"",
		fmt.Sprintf("节点：<code>%s</code>", html.EscapeString(host)),
		fmt.Sprintf("时间：%s", now.Format("2006-01-02 15:04:05")),
	)
	return strings.Join(lines, "\n")
}

func hostnameOr() string {
	host, _ := os.Hostname()
	if strings.TrimSpace(host) == "" {
		return "ddns-panel"
	}
	return host
}

func telegramPost(ctx context.Context, client *http.Client, token, method string, payload any, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.telegram.org/bot"+token+"/"+method, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ddns-panel/"+Version)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("无法连接 Telegram: %s", shortNetError(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("读取 Telegram 响应失败: %s", shortNetError(err))
	}
	var envelope struct {
		OK          bool            `json:"ok"`
		ErrorCode   int             `json:"error_code"`
		Description string          `json:"description"`
		Parameters  json.RawMessage `json:"parameters"`
		Result      json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return fmt.Errorf("Telegram 返回了无法解析的响应 (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || !envelope.OK {
		apiErr := &telegramAPIError{Code: envelope.ErrorCode, Description: envelope.Description}
		if apiErr.Code == 0 {
			apiErr.Code = resp.StatusCode
		}
		if len(envelope.Parameters) > 0 {
			var params struct {
				RetryAfter int `json:"retry_after"`
			}
			if json.Unmarshal(envelope.Parameters, &params) == nil {
				apiErr.RetryAfter = params.RetryAfter
			}
		}
		return apiErr
	}
	if out != nil && len(envelope.Result) > 0 {
		if err := json.Unmarshal(envelope.Result, out); err != nil {
			return fmt.Errorf("解析 Telegram 响应失败: %w", err)
		}
	}
	return nil
}

func describeTelegramError(err error) string {
	if err == nil {
		return ""
	}
	var apiErr *telegramAPIError
	if errors.As(err, &apiErr) {
		switch apiErr.Code {
		case http.StatusUnauthorized, http.StatusNotFound:
			return "Bot Token 无效或已被撤销"
		case http.StatusConflict:
			return "该 Bot 已配置 Webhook，面板无法通过轮询接收指令，请先在 BotFather 或接口中移除 Webhook"
		case http.StatusTooManyRequests:
			if apiErr.RetryAfter > 0 {
				return fmt.Sprintf("Telegram 限流，%d 秒后重试", apiErr.RetryAfter)
			}
			return "Telegram 限流，请稍后重试"
		}
		return "Telegram 返回错误: " + truncateText(apiErr.Error(), 200)
	}
	return truncateText(err.Error(), 200)
}

func waitCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
