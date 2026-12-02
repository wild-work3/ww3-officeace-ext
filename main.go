// officeace-ext：华为云 OfficeAce（CodeArts 盘古助手）渠道插件。
//
// 渠道特性：device_poll 变体登录（服务端 state 轮询）+ DPoP/PKCE + 临时 AK/SK
// 双层凭据（数据面走不过期的网关 Basic，控制面走 V11/V4 签名的临时 AK/SK）。
// 模型前缀 officeace。
//
// 命令行形态（契约见 protocol/docs/PLUGIN_CLI.md）：
//
//	officeace-ext.exe <command> --data <dir> [--switch value ...]
//
//	call          协议本体：stdin 读一帧 invoke → 事件 + result → 退出（core 的调用方式）
//	manifest      输出 manifest.json
//	ping          控制面逐项自检
//	login         发起浏览器登录（--wait N 轮询到成功，缺省等满 10 分钟授权窗口）
//	status        查询一次登录状态（--flow <id>）
//	accounts      列出已保存账号（脱敏）
//	models        拉模型列表（带 officeace/ 前缀）
//	credits       查积分余额与额度明细
//	checkin       每日签到（领取 officeace_points）
//	refresh       手动刷新临时凭据（refresh_token 一次性）
//	chat          直接对话，正文打到 stdout
//
// 登录流程状态落盘 <data>/auths/flows/<flow_id>.json（W3-20），因此 login 与
// status 各自是独立进程也能续接——core 无需插件常驻。
//
// 数据目录（W3-22）：<data>/{auths,logs,stat}。
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"wild-work3/officeace-ext/internal/channel"
	"wild-work3/officeace-ext/internal/oa"
	"github.com/wild-work3/ww3-protocol/chat"
	"github.com/wild-work3/ww3-protocol/cli"
	"github.com/wild-work3/ww3-protocol/plugin"
)

// dataDirGlobal 是本次进程解析出的数据目录（便利命令要显式传给子进程）。
var dataDirGlobal string

func main() {
	app := cli.NewApp("officeace-ext", "华为云 OfficeAce（盘古助手）渠道插件", "call")
	channelManifest := channel.Manifest()
	app.SetManifestVersion(channelManifest.ID, channelManifest.Version,
		channelManifest.Protocol.Min, channelManifest.Protocol.Max) // --version 自报身份（W3-57）

	// ---- 协议本体 ----
	cCall := app.Cmd("call", "协议本体：一次性执行一条 invoke（core 的调用方式）")
	pCall := cCall.Str("data", "", "插件数据目录（缺省 $WW3_DATA，再缺省 exe 目录）")
	cManifest := app.Cmd("manifest", "输出 manifest.json")
	pManOut := cManifest.Str("out", "", "写到文件（缺省打到 stdout）")

	// ---- 便利命令 ----
	cPing := app.Cmd("ping", "控制面逐项自检")
	nPing := addNetFlags(cPing)
	cLogin := app.Cmd("login", "发起华为云浏览器登录并轮询到完成")
	nLogin := addNetFlags(nLoginCfg(cLogin))
	loginWait := cLogin.Int("wait", int(oa.LoginTTL/time.Second), "轮询等待秒数（0=只打印 auth_url 与 flow_id）")
	cStatus := app.Cmd("status", "查询一次登录状态")
	nStatus := addNetFlags(cStatus)
	statusFlow := cStatus.Str("flow", "", "登录流程 ID（login 命令输出）")
	cAccounts := app.Cmd("accounts", "列出已保存账号（脱敏）")
	nAccounts := addNetFlags(cAccounts)
	cModels := app.Cmd("models", "拉取模型列表（带 officeace/ 前缀）")
	nModels := addNetFlags(nModelsCfg(cModels))
	cCredits := app.Cmd("credits", "查积分余额与额度明细")
	nCredits := addNetFlags(nCreditsCfg(cCredits))
	creditsUID := cCredits.Str("uid", "", "账号标识（缺省取第一个）")
	cCheckin := app.Cmd("checkin", "每日签到（领取 officeace_points）")
	nCheckin := addNetFlags(nCheckinCfg(cCheckin))
	checkinUID := cCheckin.Str("uid", "", "账号标识（缺省全部账号）")
	cRefresh := app.Cmd("refresh", "手动刷新临时凭据（refresh_token 一次性，用后即换）")
	nRefresh := addNetFlags(nRefreshCfg(cRefresh))
	refreshUID := cRefresh.Str("uid", "", "账号标识（缺省取第一个）")
	cChat := app.Cmd("chat", "发起一次对话，正文打到 stdout")
	nChat := addNetFlags(cChat)
	chatModel := cChat.Str("model", os.Getenv("WW3_MODEL"), "模型名，如 officeace/glm-5.3（也接受裸名）")
	chatPrompt := cChat.Str("prompt", "你好，请用一句话自我介绍", "提示词")
	chatRaw := cChat.Str("raw", "", "直接给出 chat.generate 的 JSON 请求体（调试用，覆盖 --prompt）")

	cmd, err := app.Parse(os.Args[1:])
	if err != nil {
		if err == cli.ErrHelp {
			return
		}
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(2)
	}

	var dataFlag string
	switch cmd.CmdName() {
	case "call":
		dataFlag = *pCall
	case "ping":
		dataFlag = *nPing.data
	case "login":
		dataFlag = *nLogin.data
	case "status":
		dataFlag = *nStatus.data
	case "accounts":
		dataFlag = *nAccounts.data
	case "models":
		dataFlag = *nModels.data
	case "credits":
		dataFlag = *nCredits.data
	case "checkin":
		dataFlag = *nCheckin.data
	case "refresh":
		dataFlag = *nRefresh.data
	case "chat":
		dataFlag = *nChat.data
	}
	dataDirGlobal = cli.ResolveData(dataFlag)
	// manifest 是纯元数据命令（core/gateway 安装对表会跑它），不该为它建数据目录：
	// core 调 `exe manifest` 时不带 --data，若这里无条件 NewLogger，日志会落到 exe 所在
	// 目录（plugins/<id>/logs/），污染安装树（W3-58）。
	if cmd.CmdName() != "manifest" {
		channel.Log, _ = cli.NewLogger("officeace", cli.LogPath(dataDirGlobal, "officeace"))
		if channel.Log != nil {
			defer channel.Log.Close()
		}
	}

	switch cmd.CmdName() {
	case plugin.ModeCall:
		if err := channel.Serve(context.Background(), dataDirGlobal, os.Stdin, os.Stdout); err != nil {
			fail("%s 退出: %v", cmd.CmdName(), err)
		}
	case "manifest":
		b, _ := json.MarshalIndent(channel.Manifest(), "", "  ")
		if *pManOut != "" {
			if err := os.WriteFile(*pManOut, append(b, '\n'), 0o644); err != nil {
				fail("写 %s 失败: %v", *pManOut, err)
			}
			fmt.Fprintf(os.Stderr, "已写出 %s\n", *pManOut)
			return
		}
		fmt.Println(string(b))
	case "login":
		runLogin(nLogin.cfg(), *loginWait)
	case "status":
		runStatus(nStatus.cfg(), *statusFlow)
	case "accounts":
		fmt.Println(cli.RedactJSON(callOnce("accounts.list", map[string]any{"config": nAccounts.cfg()})))
	case "models":
		fmt.Println(cli.RedactJSON(callOnce("models.list", map[string]any{"config": nModels.cfg()})))
	case "credits":
		fmt.Println(cli.RedactJSON(callOnce("credits.get", map[string]any{"config": nCredits.cfg(), "uid": *creditsUID})))
	case "checkin":
		fmt.Println(cli.RedactJSON(callOnce("accounts.checkin", map[string]any{"config": nCheckin.cfg(), "uid": *checkinUID})))
	case "refresh":
		fmt.Println(cli.RedactJSON(callOnce("accounts.refresh", map[string]any{"config": nRefresh.cfg(), "uid": *refreshUID})))
	case "chat":
		runChat(nChat.cfg(), "", *chatModel, *chatPrompt, *chatRaw)
	case "ping":
		runPing(nPing.cfg())
	default:
		fail("未知命令: %s", cmd.CmdName())
	}
}

// netFlags 是 §3 契约网络开关。
type netFlags struct {
	data    *string
	config  *string
	auth    *string
	proxy   *string
	baseURL *string
	timeout *int
	region  *string
}

// addNetFlags 挂标准网络开关；region 是 officeace 特有（华为云区域）。
func addNetFlags(c *cli.Command) *netFlags {
	n := &netFlags{
		data:    c.Str("data", "", "插件数据目录（缺省 $WW3_DATA，再缺省 exe 目录）"),
		config:  c.Str("config", "", "渠道配置 JSON，或 @文件路径"),
		auth:    c.Str("auth", os.Getenv("WW3_AUTH"), "账号标识（凭据文件名或 uid）"),
		proxy:   c.Str("proxy", os.Getenv("WW3_PROXY"), "出站代理"),
		baseURL: c.Str("base-url", os.Getenv("WW3_BASE_URL"), "上游基址覆盖（联调/自建反代；同时覆盖云控制面/STS/授权页/模型网关）"),
	}
	n.timeout = c.Int("timeout", oa.DefaultTimeoutSeconds, "上游超时（秒）")
	return n
}

// nXxxCfg 是把 --region 也挂上某命令的小包装（保持 addNetFlags 单一形状）。
func nLoginCfg(c *cli.Command) *cli.Command   { return c }
func nModelsCfg(c *cli.Command) *cli.Command  { return c }
func nCreditsCfg(c *cli.Command) *cli.Command { return c }
func nCheckinCfg(c *cli.Command) *cli.Command { return c }
func nRefreshCfg(c *cli.Command) *cli.Command { return c }

// cfg 组装渠道配置：--config 为底，其余显式开关覆盖。
func (n *netFlags) cfg() map[string]any {
	cfg := map[string]any{}
	if s := *n.config; s != "" {
		if err := json.Unmarshal([]byte(cli.ConfigArg(s)), &cfg); err != nil {
			fail("--config 解析失败: %v", err)
		}
	}
	if v := *n.baseURL; v != "" {
		cfg["base_url"] = v
	}
	if v := *n.proxy; v != "" {
		cfg["proxy"] = v
	}
	if *n.timeout > 0 {
		cfg["timeout"] = *n.timeout
	}
	if v := *n.auth; v != "" {
		cfg["auth"] = v
	}
	return cfg
}

// callOnce 起一个一次性子进程调一个方法（与 core 的调用方式完全一致，不存在 CLI 专用捷径）。
// --data 必须显式传给子进程，否则子进程按 $WW3_DATA / exe 目录解析，会与父进程分裂。
func callOnce(method string, params any) string {
	r, err := spawnInvoke(method, params)
	if err != nil {
		fail("%s 失败: %v", method, err)
	}
	return r
}

// spawnInvoke 起一次性子进程调一个方法并返回裸 result（逐项报告失败用）。
func spawnInvoke(method string, params any) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	args := []string{plugin.ModeCall}
	if dataDirGlobal != "" {
		args = append(args, "--data", dataDirGlobal)
	}
	p, err := cli.Spawn("officeace-call", exe, args, channel.Log)
	if err != nil {
		return "", err
	}
	defer p.Close()
	res, err := p.InvokeSimple(context.Background(), method, params)
	if err != nil {
		return "", err
	}
	return string(res.Raw), nil
}

// runLogin 发起浏览器登录并轮询到完成。
//
// 流程状态落盘 <data>/auths/flows/<flow_id>.json，所以每次 status 都是一次独立
// 进程，与 core 的调用方式完全一致（W3-20 无常驻）。
func runLogin(cfg map[string]any, waitSec int) {
	var br struct {
		FlowID  string `json:"flow_id"`
		AuthURL string `json:"auth_url"`
	}
	_ = json.Unmarshal([]byte(callOnce("auth.begin",
		map[string]any{"method": "oauth", "region": cfg["region"], "config": cfg})), &br)
	fmt.Fprintf(os.Stderr, "请打开以下地址完成华为云登录（10 分钟内有效）：\n%s\n", br.AuthURL)
	fmt.Fprintln(os.Stderr, br.FlowID) // flow_id 走 stderr：stdout 留给协议输出
	fmt.Println(br.FlowID)             // 脚本消费：stdout 只输出 flow_id

	if waitSec <= 0 {
		return
	}
	deadline := time.Now().Add(time.Duration(waitSec) * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(oa.PollInterval)
		var st struct {
			State   string `json:"state"`
			Hint    string `json:"hint"`
			Account *struct {
				UID      string `json:"uid"`
				Nickname string `json:"nickname"`
				AuthFile string `json:"auth_file"`
			} `json:"account"`
		}
		_ = json.Unmarshal([]byte(callOnce("auth.status",
			map[string]any{"flow_id": br.FlowID, "config": cfg})), &st)
		fmt.Fprintf(os.Stderr, "  [status] %s %s\n", st.State, st.Hint)
		switch st.State {
		case "success":
			if st.Account != nil {
				fmt.Fprintf(os.Stderr, "登录成功：%s（auth=%s）\n", st.Account.Nickname, st.Account.AuthFile)
			}
			return
		case "failed", "expired", "cancelled":
			fail("登录失败：%s", st.Hint)
		}
	}
	fail("登录等待超时（可稍后用 status --flow %s 继续查询）", br.FlowID)
}

func runStatus(cfg map[string]any, flowID string) {
	if flowID == "" {
		fail("缺少 --flow")
	}
	fmt.Fprintln(os.Stderr, cli.RedactJSON(callOnce("auth.status",
		map[string]any{"flow_id": flowID, "config": cfg})))
}

// runPing 控制面逐项自检。
//
// 刻意**不**探 models.list：那是唯一会打真实上游的探针，而 ping 应当是纯离线自检
// （AGENTS §6：不得对真实上游做穷举/批量探测）。
func runPing(cfg map[string]any) {
	probes := []string{"config.schema", "auth.methods", "accounts.list", "credits.get",
		"accounts.resource_detail", "stats.get", "health.check"}
	for _, m := range probes {
		r, err := spawnInvoke(m, map[string]any{"config": cfg})
		if err != nil {
			fmt.Fprintf(os.Stderr, "✗ %s: %v\n", m, err)
			continue
		}
		fmt.Fprintf(os.Stderr, "✓ %s → %s\n", m, truncateStr(r, 260))
	}
}

// runChat 命令行直接对话：spawn 自身 call 子进程走真实 IPC，正文打到 stdout。
func runChat(cfg map[string]any, authName, model, prompt, rawBody string) {
	if model == "" {
		model = oa.PrefixModel(oa.DefaultModel)
	}
	req := chat.GenerateRequest{Model: model, Stream: true, AccountUID: authName,
		ConversationID: fmt.Sprintf("cli-%d", os.Getpid())}
	if rawBody != "" {
		if err := json.Unmarshal([]byte(rawBody), &req); err != nil {
			fail("--raw 解析失败: %v", err)
		}
	} else {
		req.Messages = []chat.ChatMessage{{Role: "user", Content: prompt}}
	}
	req.ChannelConfig, _ = json.Marshal(cfg)

	exe, err := os.Executable()
	if err != nil {
		fail("定位自身可执行文件失败: %v", err)
	}
	args := []string{plugin.ModeCall}
	if dataDirGlobal != "" {
		args = append(args, "--data", dataDirGlobal)
	}
	p, err := cli.Spawn("officeace-call", exe, args, channel.Log)
	if err != nil {
		fail("启动子进程失败: %v", err)
	}
	defer p.Close()
	p.Out = os.Stdout // 正文实时输出到 stdout
	res, err := p.Invoke(context.Background(), cli.Step{Method: "chat.generate", Params: req, Stream: true})
	if err != nil {
		fail("chat.generate 失败: %v", err)
	}
	fmt.Fprintf(os.Stderr, "\n[结果] ok=%v finish=%s tokens=%d/%d 耗时=%dms 首字=%dms\n",
		res.OK, res.Finish, res.UsageInt("prompt_tokens"), res.UsageInt("completion_tokens"),
		res.UsageInt("time_ms"), res.UsageInt("first_token_ms"))
	if !res.OK {
		os.Exit(2)
	}
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(1)
}
