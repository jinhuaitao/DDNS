package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNormalizeRecordName(t *testing.T) {
	valid := map[string]string{
		" Example.COM. ":                    "example.com",
		"https://Home.Example.com/path?q=1": "home.example.com",
		"*.example.com":                     "*.example.com",
		"foo_bar.example.com":               "foo_bar.example.com",
		"home.example.com.":                 "home.example.com",
	}
	for input, want := range valid {
		got, err := normalizeRecordName(input)
		if err != nil {
			t.Fatalf("normalizeRecordName(%q) 返回错误: %v", input, err)
		}
		if got != want {
			t.Fatalf("normalizeRecordName(%q) = %q, want %q", input, got, want)
		}
	}

	invalid := []string{
		"",
		"localhost",
		"127.0.0.1",
		"-bad.example.com",
		"bad-.example.com",
		"a..example.com",
		"bad label.example.com",
		"例子.com",
		strings.Repeat("a", 64) + ".example.com",
		strings.Repeat("a.", 130) + "com",
	}
	for _, input := range invalid {
		if _, err := normalizeRecordName(input); err == nil {
			t.Fatalf("normalizeRecordName(%q) 应返回错误", input)
		}
	}
}

func TestNormalizeRecordTypeAndSource(t *testing.T) {
	if got, err := normalizeRecordType(" aaaa "); err != nil || got != "AAAA" {
		t.Fatalf("AAAA 解析失败: %q %v", got, err)
	}
	if _, err := normalizeRecordType("CNAME"); err == nil {
		t.Fatal("CNAME 应被拒绝")
	}
	if got := normalizeIPSource(" INTERFACE "); got != sourceInterface {
		t.Fatalf("来源 = %q, want %q", got, sourceInterface)
	}
	if got := normalizeIPSource("something"); got != sourceAPI {
		t.Fatalf("未知来源应回退到 API，得到 %q", got)
	}
}

func TestNormalizeTTL(t *testing.T) {
	cases := map[string]int{"": 1, "1": 1, "60": 60, "3600": 3600}
	for input, want := range cases {
		got, err := normalizeTTL(input)
		if err != nil || got != want {
			t.Fatalf("normalizeTTL(%q) = %d, %v; want %d", input, got, err, want)
		}
	}
	for _, input := range []string{"2", "0", "-1", "abc"} {
		if _, err := normalizeTTL(input); err == nil {
			t.Fatalf("normalizeTTL(%q) 应返回错误", input)
		}
	}
}

func TestValidateCredentials(t *testing.T) {
	if _, err := validateUsername(" admin "); err != nil {
		t.Fatalf("合法用户名被拒绝: %v", err)
	}
	for _, name := range []string{"ab", strings.Repeat("a", 33), "a b", "a\tb"} {
		if _, err := validateUsername(name); err == nil {
			t.Fatalf("用户名 %q 应被拒绝", name)
		}
	}
	if err := validatePassword("12345678"); err != nil {
		t.Fatalf("合法密码被拒绝: %v", err)
	}
	if err := validatePassword("1234567"); err == nil {
		t.Fatal("过短密码应被拒绝")
	}
	if err := validatePassword(strings.Repeat("密", 25)); err == nil {
		t.Fatal("超过 72 字节的密码应被拒绝")
	}
}

func TestValidTelegramChatID(t *testing.T) {
	for _, ok := range []string{"123456789", "-1001234567890", " 42 "} {
		if !validTelegramChatID(ok) {
			t.Fatalf("validTelegramChatID(%q) 应为 true", ok)
		}
	}
	for _, bad := range []string{"", "-", "abc", "12a", "1 2", strings.Repeat("9", 22)} {
		if validTelegramChatID(bad) {
			t.Fatalf("validTelegramChatID(%q) 应为 false", bad)
		}
	}
}

func TestParseTelegramChatIDs(t *testing.T) {
	ids, err := parseTelegramChatIDs("")
	if err != nil || len(ids) != 0 {
		t.Fatalf("空输入应返回空列表: %v %v", ids, err)
	}
	ids, err = parseTelegramChatIDs("5091290643,-5271592079")
	if err != nil || len(ids) != 2 || ids[0] != "5091290643" || ids[1] != "-5271592079" {
		t.Fatalf("解析多个 Chat ID 失败: %v %v", ids, err)
	}
	ids, err = parseTelegramChatIDs(" 5091290643 ， -5271592079\n5091290643 ; ")
	if err != nil || len(ids) != 2 || ids[0] != "5091290643" || ids[1] != "-5271592079" {
		t.Fatalf("分隔符与去重处理不正确: %v %v", ids, err)
	}
	for _, bad := range []string{"abc", "5091290643,abc", "-", "12,34x"} {
		if _, err := parseTelegramChatIDs(bad); err == nil {
			t.Fatalf("parseTelegramChatIDs(%q) 应返回错误", bad)
		}
	}
	many := make([]string, 0, maxTelegramChatIDs+1)
	for i := 1; i <= maxTelegramChatIDs+1; i++ {
		many = append(many, strconv.Itoa(100000+i))
	}
	if _, err := parseTelegramChatIDs(strings.Join(many, ",")); err == nil {
		t.Fatal("超过数量上限应返回错误")
	}
}

func TestSafeNext(t *testing.T) {
	cases := map[string]string{
		"":                    "/",
		"/history?page=2":     "/history?page=2",
		"https://evil.com/x":  "/",
		"//evil.com/x":        "/",
		"javascript:alert(1)": "/",
		"history":             "/",
		"/path#section":       "/path",
	}
	for input, want := range cases {
		if got := safeNext(input); got != want {
			t.Fatalf("safeNext(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestParsePositiveInt(t *testing.T) {
	if n, err := parsePositiveInt(" 7 "); err != nil || n != 7 {
		t.Fatalf("parsePositiveInt = %d, %v", n, err)
	}
	for _, input := range []string{"0", "-3", "x", ""} {
		if _, err := parsePositiveInt(input); err == nil {
			t.Fatalf("parsePositiveInt(%q) 应返回错误", input)
		}
	}
}

func TestTTLHelpers(t *testing.T) {
	if got := effectiveTTL(Domain{TTL: 300}); got != 300 {
		t.Fatalf("effectiveTTL = %d, want 300", got)
	}
	if got := effectiveTTL(Domain{TTL: 300, Proxied: true}); got != 1 {
		t.Fatalf("代理记录应使用自动 TTL，得到 %d", got)
	}
	if got := formatTTL(3600); got != "1 小时" {
		t.Fatalf("formatTTL(3600) = %q", got)
	}
	if got := formatTTL(120); got != "2 分钟" {
		t.Fatalf("formatTTL(120) = %q", got)
	}
	if got := (Domain{TTL: 1}).TTLText(); got != "自动" {
		t.Fatalf("TTLText = %q", got)
	}
}

func TestIPHelpers(t *testing.T) {
	if !ipEqual("2001:db8::1", "2001:0DB8:0:0:0:0:0:1") {
		t.Fatal("等价 IPv6 应判定相等")
	}
	if !ipEqual("203.0.113.1", " 203.0.113.1 ") {
		t.Fatal("去除空格后的 IPv4 应判定相等")
	}
	if ipEqual("203.0.113.1", "203.0.113.2") {
		t.Fatal("不同 IP 不应判定相等")
	}
	if !publicIPForFamily(net.ParseIP("8.8.8.8"), "A") {
		t.Fatal("8.8.8.8 应是有效的 A 记录地址")
	}
	if publicIPForFamily(net.ParseIP("8.8.8.8"), "AAAA") {
		t.Fatal("IPv4 不应通过 AAAA 校验")
	}
	if publicIPForFamily(net.ParseIP("192.168.1.1"), "A") {
		t.Fatal("内网地址不应通过公网校验")
	}
	if !publicIPForFamily(net.ParseIP("2606:4700:4700::1111"), "AAAA") {
		t.Fatal("公网 IPv6 应通过校验")
	}
	if publicIPForFamily(net.ParseIP("fe80::1"), "AAAA") {
		t.Fatal("链路本地地址不应通过公网校验")
	}
}

func TestParseBackupV2(t *testing.T) {
	data := []byte(`{
		"app":"ddns-panel",
		"format":2,
		"settings":{"cf_token":"cf-token","telegram_bot_token":"tg","telegram_chat_id":"1","sync_minutes":10},
		"domains":[{"record_name":"home.example.com","record_type":"A","ip_source":"api","enabled":false,"ttl":300}]
	}`)
	file, legacy, err := parseBackup(data)
	if err != nil {
		t.Fatalf("解析 v2 备份失败: %v", err)
	}
	if legacy {
		t.Fatal("v2 备份不应被识别为旧格式")
	}
	if file.Format != 2 || file.Setting.CFToken != "cf-token" || len(file.Domains) != 1 {
		t.Fatalf("v2 备份内容不正确: %+v", file)
	}
	if file.Domains[0].Enabled == nil || *file.Domains[0].Enabled {
		t.Fatal("应保留停用状态")
	}
}

func TestParseBackupErrors(t *testing.T) {
	cases := []string{
		`not json`,
		`{"app":"ddns-panel","format":99,"settings":{}}`,
		`{"app":"ddns-panel","format":2,"domains":[]}`,
		`{"nothing":true}`,
	}
	for _, input := range cases {
		if _, _, err := parseBackup([]byte(input)); err == nil {
			t.Fatalf("parseBackup(%q) 应返回错误", input)
		}
	}
}

func TestParseLegacyBackup(t *testing.T) {
	data := []byte(`{
		"Setting":{"CFToken":"old-token","TelegramBotToken":"","TelegramChatID":""},
		"Domains":[{"RecordName":"legacy.example.com","RecordType":"AAAA","IPSource":"interface","InterfaceName":"eth0","LastIP":"2001:db8::1"}]
	}`)
	file, legacy, err := parseBackup(data)
	if err != nil {
		t.Fatalf("解析旧版备份失败: %v", err)
	}
	if !legacy || file.Format != 1 || len(file.Domains) != 1 {
		t.Fatalf("旧版备份识别不正确: legacy=%v file=%+v", legacy, file)
	}
	if file.Domains[0].Enabled == nil || !*file.Domains[0].Enabled {
		t.Fatal("旧版域名默认应为启用状态")
	}
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DDNS_ADDR", "")
	t.Setenv("DDNS_DATA_DIR", dir)
	t.Setenv("DDNS_COOKIE_SECURE", "auto")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig 失败: %v", err)
	}
	if cfg.Addr != ":8080" || cfg.DataDir != dir || !strings.HasSuffix(cfg.DBPath, "ddns_panel.db") {
		t.Fatalf("配置不正确: %+v", cfg)
	}

	t.Setenv("DDNS_COOKIE_SECURE", "sometimes")
	if _, err := loadConfig(); err == nil {
		t.Fatal("非法 DDNS_COOKIE_SECURE 应返回错误")
	}
}

func TestParseBotCommand(t *testing.T) {
	cases := []struct {
		input  string
		cmd    string
		args   []string
		wantOK bool
	}{
		{"/ip", "ip", nil, true},
		{"/ip@DDNSPanelBot a", "ip", []string{"a"}, true},
		{"  /IP   AAAA  ", "ip", []string{"AAAA"}, true},
		{"/help", "help", nil, true},
		{"/start", "start", nil, true},
		{"hello", "", nil, false},
		{"", "", nil, false},
		{"/", "", nil, false},
		{"/ip-now", "", nil, false},
		{"ip", "", nil, false},
		{"/ip a b c d e f", "ip", []string{"a", "b", "c", "d"}, true},
	}
	for _, tc := range cases {
		cmd, args, ok := parseBotCommand(tc.input)
		if ok != tc.wantOK {
			t.Fatalf("parseBotCommand(%q) ok = %v, want %v", tc.input, ok, tc.wantOK)
		}
		if !ok {
			continue
		}
		if cmd != tc.cmd {
			t.Fatalf("parseBotCommand(%q) cmd = %q, want %q", tc.input, cmd, tc.cmd)
		}
		if len(args) != len(tc.args) {
			t.Fatalf("parseBotCommand(%q) args = %v, want %v", tc.input, args, tc.args)
		}
		for i := range args {
			if args[i] != tc.args[i] {
				t.Fatalf("parseBotCommand(%q) args = %v, want %v", tc.input, args, tc.args)
			}
		}
	}
}

func TestParseIPFamilyArg(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{nil, ""},
		{[]string{"a"}, "A"},
		{[]string{"V4"}, "A"},
		{[]string{"aaaa"}, "AAAA"},
		{[]string{"IPv6"}, "AAAA"},
	}
	for _, tc := range cases {
		got, err := parseIPFamilyArg(tc.args)
		if err != nil || got != tc.want {
			t.Fatalf("parseIPFamilyArg(%v) = %q, %v; want %q", tc.args, got, err, tc.want)
		}
	}
	for _, args := range [][]string{{"mx"}, {"a", "aaaa"}} {
		if _, err := parseIPFamilyArg(args); err == nil {
			t.Fatalf("parseIPFamilyArg(%v) 应返回错误", args)
		}
	}
}

func TestBuildIPReplyBothFamilies(t *testing.T) {
	fetch := func(ctx context.Context, recordType string) (string, error) {
		if recordType == "A" {
			return "203.0.113.9", nil
		}
		return "2001:db8::9", nil
	}
	now := time.Date(2026, 12, 29, 17, 52, 20, 0, time.UTC)
	out := buildIPReply(context.Background(), "", fetch, "node<1>", now)
	for _, want := range []string{
		"公网 IPv4：<code>203.0.113.9</code>",
		"公网 IPv6：<code>2001:db8::9</code>",
		"节点：<code>node&lt;1&gt;</code>",
		"时间：2026-12-29 17:52:20",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("回复缺少 %q:\n%s", want, out)
		}
	}
}

func TestBuildIPReplySingleFamilyAndFailure(t *testing.T) {
	fetch := func(ctx context.Context, recordType string) (string, error) {
		if recordType == "A" {
			return "203.0.113.9", nil
		}
		return "", errors.New("无法获取公网 IPv6（ipify: 连接超时）")
	}
	onlyV6 := buildIPReply(context.Background(), "AAAA", fetch, "nas", time.Now())
	if !strings.Contains(onlyV6, "无法获取公网 IPv6") {
		t.Fatalf("AAAA 失败原因未回显:\n%s", onlyV6)
	}
	if strings.Contains(onlyV6, "公网 IPv4") {
		t.Fatalf("仅查询 AAAA 时不应出现 IPv4 行:\n%s", onlyV6)
	}

	both := buildIPReply(context.Background(), "", fetch, "nas", time.Now())
	if !strings.Contains(both, "公网 IPv4：<code>203.0.113.9</code>") {
		t.Fatalf("IPv4 成功时不应受 IPv6 失败影响:\n%s", both)
	}
	if !strings.Contains(both, "服务器可能没有 IPv6 出口") {
		t.Fatalf("默认查询的 IPv6 失败提示不友好:\n%s", both)
	}
}

func TestDescribeTelegramError(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{&telegramAPIError{Code: http.StatusUnauthorized}, "Bot Token 无效"},
		{&telegramAPIError{Code: http.StatusConflict}, "Webhook"},
		{&telegramAPIError{Code: http.StatusTooManyRequests, RetryAfter: 7}, "7 秒"},
		{errors.New("无法连接 Telegram: 连接超时"), "无法连接 Telegram"},
	}
	for _, tc := range cases {
		got := describeTelegramError(tc.err)
		if !strings.Contains(got, tc.want) {
			t.Fatalf("describeTelegramError(%v) = %q, 期望包含 %q", tc.err, got, tc.want)
		}
	}
	if got := describeTelegramError(nil); got != "" {
		t.Fatalf("describeTelegramError(nil) = %q, want empty", got)
	}
}
