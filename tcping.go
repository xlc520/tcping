// tcping.go 使用 TCP 探测目标
package main

import (
	"bufio"
	"context"
	"flag"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/go-github/v45/github"
)

const (
	owner      = "xlc520"
	repo       = "tcping"
	dnsTimeout = 2 * time.Second
)

// printer 是打印器需要实现的方法集合。
//
// 打印器不应修改任何已有数据，也不应进行计算。
// 只应对给定数据执行可视化输出。
type printer interface {
	// printStart 应在程序启动后打印第一条消息。
	// 该消息只在最开始打印一次。
	printStart(hostname string, port uint16)

	// printProbeSuccess 应在每次探测成功后打印消息。
	// hostname 可能为空，表示正在探测 IP 地址。
	// streak 为连续成功的探测次数。
	printProbeSuccess(sourceAddr string, userInput userInput, streak uint, rtt float32)

	// printProbeFail 应在每次探测失败后打印消息。
	// hostname 可能为空，表示正在探测 IP 地址。
	// streak 为连续失败的探测次数。
	printProbeFail(userInput userInput, streak uint)

	// printRetryingToResolve 应打印正在解析 IP 的主机名提示。
	//
	// 仅在使用 -r 标志时才会打印。
	printRetryingToResolve(hostname string)

	// printTotalDownTime 应打印一次不可用的持续时长。
	//
	// 当主机不可用一段时间后，最新一次探测成功（恢复可用）时调用。
	printTotalDownTime(downtime time.Duration)

	// printStatistics 应打印统计信息。
	//
	// 在退出时以及用户按下回车时调用。
	printStatistics(s tcping)

	// printVersion 应打印当前版本。
	printVersion()

	// printInfo 应打印与探测无直接关系的提示信息。
	//
	// 例如：通过 -u 标志提示有新版本。
	printInfo(format string, args ...any)

	// printError 应打印错误信息。
	// 打印器也应在需要时为字符串追加 \n。
	printError(format string, args ...any)
}

type tcping struct {
	printer                   // printer 保存用于输出信息与数据的打印器实现。
	startTime                 time.Time
	endTime                   time.Time
	startOfUptime             time.Time
	startOfDowntime           time.Time
	lastSuccessfulProbe       time.Time
	lastUnsuccessfulProbe     time.Time
	ticker                    *time.Ticker // ticker 用于控制探测间隔。
	longestUptime             longestTime
	longestDowntime           longestTime
	rtt                       []float32
	hostnameChanges           []hostnameChange
	userInput                 userInput
	ongoingSuccessfulProbes   uint
	ongoingUnsuccessfulProbes uint
	totalDowntime             time.Duration
	totalUptime               time.Duration
	totalSuccessfulProbes     uint
	totalUnsuccessfulProbes   uint
	retriedHostnameLookups    uint
	rttResults                rttResult
	destWasDown               bool // destWasDown 用于判断停机时长。
	destIsIP                  bool // destIsIP 用于在未提供主机名时避免重复打印 IP 信息。
}

type userInput struct {
	ip                       netip.Addr
	hostname                 string
	networkInterface         networkInterface
	retryHostnameLookupAfter uint // retryHostnameLookupAfter 表示失败若干次后重试解析主机名。
	probesBeforeQuit         uint
	timeout                  time.Duration
	intervalBetweenProbes    time.Duration
	port                     uint16
	useIPv4                  bool
	useIPv6                  bool
	shouldRetryResolve       bool
	showFailuresOnly         bool
	showSourceAddress        bool
	verbose                  bool
}

type genericUserInputArgs struct {
	retryResolve         *uint
	probesBeforeQuit     *uint
	timeout              *float64
	secondsBetweenProbes *float64
	intName              *string
	showFailuresOnly     *bool
	showSourceAddress    *bool
	verbose              *bool
	args                 []string
}

type networkInterface struct {
	remoteAddr *net.TCPAddr
	dialer     net.Dialer
	use        bool
}

type longestTime struct {
	start    time.Time
	end      time.Time
	duration time.Duration
}

type rttResult struct {
	min        float32
	max        float32
	average    float32
	hasResults bool
}

type hostnameChange struct {
	Addr netip.Addr `json:"addr,omitempty"`
	When time.Time  `json:"when,omitempty"`
}

// signalHandler 捕获 SIGINT 与 SIGTERM 并打印 tcping 统计信息。
func signalHandler(tcping *tcping) {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigChan
		shutdown(tcping)
	}()
}

// monitorSTDIN 监听 stdin，判断是否按下回车键。
func monitorSTDIN(stdinChan chan bool) {
	reader := bufio.NewReader(os.Stdin)
	for {
		input, _ := reader.ReadString('\n')

		if input == "\n" || input == "\r" || input == "\r\n" {
			stdinChan <- true
		}
	}
}

// printStats 是 printStatistics 的辅助方法，面向当前打印器。
//
// 应优先使用该方法，因为它会预先完成必要的计算。
func (t *tcping) printStats() {
	if t.destWasDown {
		calcLongestDowntime(t, time.Since(t.startOfDowntime))
	} else {
		calcLongestUptime(t, time.Since(t.startOfUptime))
	}
	t.rttResults = calcMinAvgMaxRttTime(t.rtt)

	t.printStatistics(*t)
}

// shutdown 计算 endTime，打印统计信息并调用 os.Exit(0)。
// 该方法应作为主要退出入口。
func shutdown(tcping *tcping) {
	tcping.endTime = time.Now()
	tcping.printStats()

	// 若打印器为 database，退出前先关闭连接。
	if db, ok := tcping.printer.(*database); ok {
		db.conn.Close()
	}

	// 若打印器为 csvPrinter，退出前调用清理函数。
	if cp, ok := tcping.printer.(*csvPrinter); ok {
		cp.cleanup()
	}

	os.Exit(0)
}

// usage 打印 tcping 的用法。
func usage() {
	executableName := os.Args[0]

	colorLightCyan("\n%s\n\n", T("UsageHeader", map[string]interface{}{"Version": version}))
	colorRed("%s\n", T("UsageTryRunning", map[string]interface{}{"Name": executableName}))
	colorRed("%s\n", T("UsageHostPort", map[string]interface{}{"Name": executableName}))
	colorRed("%s\n", T("UsageExample", map[string]interface{}{"Name": executableName}))
	colorRed("%s\n", T("UsageColonFormat"))
	colorRed("%s\n", T("UsageColonExample", map[string]interface{}{"Name": executableName}))
	colorYellow("\n[%s]\n", T("UsageOptionalFlags"))

	flag.VisitAll(func(f *flag.Flag) {
		flagName := f.Name
		if len(f.Name) > 1 {
			flagName = "-" + flagName
		}

		colorYellow("  -%s : %s\n", flagName, f.Usage)
	})

	os.Exit(1)
}

// setPrinter 选择输出打印器。
func setPrinter(tcping *tcping, outputJSON, prettyJSON *bool, noColor *bool, timeStamp *bool, sourceAddress *bool, outputDb *string, outputCSV *string, args []string) {
	if *prettyJSON && !*outputJSON {
		colorRed("%s", T("PrettyNoEffect"))
		usage()
	}

	if *outputJSON {
		tcping.printer = newJSONPrinter(*prettyJSON)
	} else if *outputDb != "" {
		tcping.printer = newDB(*outputDb, args)
	} else if *outputCSV != "" {
		var err error
		tcping.printer, err = newCSVPrinter(*outputCSV, timeStamp, sourceAddress)
		if err != nil {
			tcping.printError(T("ErrCreateCSV", map[string]interface{}{"Error": err}))
			os.Exit(1)
		}
	} else if *noColor {
		tcping.printer = newPlainPrinter(timeStamp)
	} else {
		tcping.printer = newColorPrinter(timeStamp)
	}
}

// showVersion 显示版本并退出。
func showVersion(tcping *tcping) {
	tcping.printVersion()
	os.Exit(0)
}

// setIPFlags 确保用户只指定 IPv4 或 IPv6 之一，并设置对应标志。
func setIPFlags(tcping *tcping, ip4, ip6 *bool) {
	if *ip4 && *ip6 {
		tcping.printError(T("ErrOnlyOneIPVersion"))
		usage()
	}
	if *ip4 {
		tcping.userInput.useIPv4 = true
	}
	if *ip6 {
		tcping.userInput.useIPv6 = true
	}
}

// setPort 校验并设置 TCP/UDP 端口。
func setPort(tcping *tcping, args []string) {
	port, err := strconv.ParseUint(args[1], 10, 16)
	if err != nil {
		tcping.printError(T("ErrInvalidPort", map[string]interface{}{"Port": args[1]}))
		os.Exit(1)
	}

	if port < 1 || port > 65535 {
		tcping.printError(T("ErrPortRange"))
		os.Exit(1)
	}
	tcping.userInput.port = uint16(port)
}

// parseHostPortArgs 同时支持 "host port" 与 "host:port" 的输入格式。
// 成功时返回恰好 2 个元素的切片 [host, port]。
func parseHostPortArgs(args []string) []string {
	if len(args) == 1 {
		// 检查单个参数是否为 "host:port" 格式。
		parts := strings.Split(args[0], ":")
		if len(parts) == 2 {
			// 合法的 "host:port" 格式。
			return parts
		} else if len(parts) > 2 {
			// 可能是带端口的 IPv6 地址，如 [::1]:8080 或 ::1:8080。
			// 尝试定位最后一个冒号作为端口分隔符。
			lastColonIndex := strings.LastIndex(args[0], ":")
			if lastColonIndex > 0 {
				host := args[0][:lastColonIndex]
				port := args[0][lastColonIndex+1:]
				// IPv6 地址可能带括号，这里去掉括号。
				host = strings.TrimPrefix(host, "[")
				host = strings.TrimSuffix(host, "]")
				return []string{host, port}
			}
		}
	}
	return args
}

// setGenericArgs 在完成合理性校验后设置通用参数。
func setGenericArgs(tcping *tcping, genericArgs genericUserInputArgs) {
	if *genericArgs.retryResolve > 0 {
		tcping.userInput.retryHostnameLookupAfter = *genericArgs.retryResolve
	}

	tcping.userInput.hostname = genericArgs.args[0]
	tcping.userInput.ip = resolveHostname(tcping)
	tcping.startTime = time.Now()
	tcping.userInput.probesBeforeQuit = *genericArgs.probesBeforeQuit
	tcping.userInput.timeout = secondsToDuration(*genericArgs.timeout)

	tcping.userInput.intervalBetweenProbes = secondsToDuration(*genericArgs.secondsBetweenProbes)
	if tcping.userInput.intervalBetweenProbes < 2*time.Millisecond {
		tcping.printError(T("ErrWaitInterval"))
		os.Exit(1)
	}

	// 这里作为追踪 IP 变化的默认初始值。
	tcping.hostnameChanges = []hostnameChange{
		{tcping.userInput.ip, time.Now()},
	}

	if tcping.userInput.hostname == tcping.userInput.ip.String() {
		tcping.destIsIP = true
	}

	if tcping.userInput.retryHostnameLookupAfter > 0 && !tcping.destIsIP {
		tcping.userInput.shouldRetryResolve = true
	}

	if *genericArgs.intName != "" {
		tcping.userInput.networkInterface = newNetworkInterface(tcping, *genericArgs.intName)
	}

	tcping.userInput.showFailuresOnly = *genericArgs.showFailuresOnly

	tcping.userInput.showSourceAddress = *genericArgs.showSourceAddress

	tcping.userInput.verbose = *genericArgs.verbose
}

// processUserInput 获取并校验用户输入。
func processUserInput(tcping *tcping) {
	// 在定义 flag 之前初始化 i18n，以便用法描述可本地化。
	initI18n(preScanLang(os.Args[1:]))

	useIPv4 := flag.Bool("4", false, T("FlagIPv4"))
	useIPv6 := flag.Bool("6", false, T("FlagIPv6"))
	retryHostnameResolveAfter := flag.Uint("r", 0, T("FlagRetryResolve"))
	probesBeforeQuit := flag.Uint("c", 4, T("FlagCount"))
	outputJSON := flag.Bool("j", false, T("FlagJSON"))
	prettyJSON := flag.Bool("pretty", false, T("FlagPretty"))
	noColor := flag.Bool("no-color", false, T("FlagNoColor"))
	showTimestamp := flag.Bool("D", false, T("FlagTimestamp"))
	saveToCSV := flag.String("csv", "", T("FlagCSV"))
	showVer := flag.Bool("v", false, T("FlagVersion"))
	checkUpdates := flag.Bool("u", false, T("FlagCheckUpdates"))
	secondsBetweenProbes := flag.Float64("i", 1, T("FlagInterval"))
	timeout := flag.Float64("t", 1, T("FlagTimeout"))
	outputDB := flag.String("db", "", T("FlagDB"))
	interfaceName := flag.String("I", "", T("FlagInterface"))
	showSourceAddress := flag.Bool("show-source-address", false, T("FlagSourceAddress"))
	showFailuresOnly := flag.Bool("show-failures-only", false, T("FlagFailuresOnly"))
	verbose := flag.Bool("V", false, T("FlagVerbose"))
	flag.Bool("verbose", false, T("FlagVerbose"))
	showHelp := flag.Bool("h", false, T("FlagHelp"))
	_ = flag.String("L", "", T("FlagLang"))
	flag.String("lang", "", T("FlagLang"))

	flag.CommandLine.Usage = usage

	permuteArgs(os.Args[1:])
	flag.Parse()

	// flag 与参数校验。
	args := flag.Args()

	// 先设置打印器，因为它们用于错误输出和其他提示。
	setPrinter(tcping, outputJSON, prettyJSON, noColor, showTimestamp, showSourceAddress, outputDB, saveToCSV, args)

	// 处理 -v 标志。
	if *showVer {
		showVersion(tcping)
	}

	// 处理 -h 标志。
	if *showHelp {
		usage()
	}

	// 处理 -u 标志。
	if *checkUpdates {
		checkForUpdates(tcping)
	}

	// 必须指定主机与端口。
	// 同时支持 "host port" 与 "host:port" 格式。
	args = parseHostPortArgs(args)

	if len(args) != 2 {
		usage()
	}

	// 校验 IPv4 与 IPv6 不能同时指定。
	setIPFlags(tcping, useIPv4, useIPv6)

	// 校验并设置端口。
	setPort(tcping, args)

	// 设置通用参数。
	genericArgs := genericUserInputArgs{
		retryResolve:         retryHostnameResolveAfter,
		probesBeforeQuit:     probesBeforeQuit,
		timeout:              timeout,
		secondsBetweenProbes: secondsBetweenProbes,
		intName:              interfaceName,
		showFailuresOnly:     showFailuresOnly,
		showSourceAddress:    showSourceAddress,
		verbose:              verbose,
		args:                 args,
	}

	setGenericArgs(tcping, genericArgs)
}

/*
permuteArgs 重新排列参数，使 flag 解析在第一个非 flag 参数之前停止。

参见：https://pkg.go.dev/flag
*/
func permuteArgs(args []string) {
	var flagArgs []string
	var nonFlagArgs []string

	for i := 0; i < len(args); i++ {
		v := args[i]
		if v[0] == '-' {
			var optionName string
			if v[1] == '-' {
				optionName = v[2:]
			} else {
				optionName = v[1:]
			}
			switch optionName {
			case "L":
				fallthrough
			case "lang":
				fallthrough
			case "c":
				fallthrough
			case "t":
				fallthrough
			case "db":
				fallthrough
			case "I":
				fallthrough
			case "i":
				fallthrough
			case "csv":
				fallthrough
			case "r":
				/* 索引越界 */
				if len(args) <= i+1 {
					usage()
				}
				/* 下一个参数是标志值 */
				optionVal := args[i+1]
				if optionVal[0] == '-' {
					usage()
				}
				flagArgs = append(flagArgs, args[i:i+2]...)
				i++
			default:
				flagArgs = append(flagArgs, args[i])
			}
		} else {
			nonFlagArgs = append(nonFlagArgs, args[i])
		}
	}
	permutedArgs := append(flagArgs, nonFlagArgs...)

	/* 替换 args */
	for i := 0; i < len(args); i++ {
		args[i] = permutedArgs[i]
	}
}

// newNetworkInterface 使用网卡的第一个 IP 地址。
// 若发生错误，会调用 tcpStats.printError 并以状态码 1 退出。
// 成功则返回 networkInterface。
func newNetworkInterface(tcping *tcping, netInterface string) networkInterface {
	var interfaceAddress net.IP

	interfaceAddress = net.ParseIP(netInterface)

	if interfaceAddress == nil {
		ief, err := net.InterfaceByName(netInterface)
		if err != nil {
			tcping.printError(T("ErrInterfaceNotFound", map[string]interface{}{"Name": netInterface}))
			os.Exit(1)
		}

		addrs, err := ief.Addrs()
		if err != nil {
			tcping.printError(T("ErrInterfaceAddresses"))
			os.Exit(1)
		}

		// 遍历可用地址，筛选合法的 IP 配置。
		for _, addr := range addrs {
			if ip := addr.(*net.IPNet).IP; ip != nil {
				// netip.Addr
				nipAddr, err := netip.ParseAddr(ip.String())
				if err != nil {
					continue
				}

				if nipAddr.Is4() && !tcping.userInput.useIPv6 {
					interfaceAddress = ip
					break
				} else if nipAddr.Is6() && !tcping.userInput.useIPv4 {
					if nipAddr.IsLinkLocalUnicast() {
						continue
					}
					interfaceAddress = ip
					break
				}
			}
		}

		if interfaceAddress == nil {
			tcping.printError(T("ErrInterfaceIP"))
			os.Exit(1)
		}
	}

	// 初始化 networkInterface 并将 use 设为 true。
	ni := networkInterface{
		use: true,
	}

	ni.remoteAddr = &net.TCPAddr{
		IP:   net.ParseIP(tcping.userInput.ip.String()),
		Port: int(tcping.userInput.port),
	}

	sourceAddr := &net.TCPAddr{
		IP: interfaceAddress,
	}

	ni.dialer = net.Dialer{
		LocalAddr: sourceAddr,
		Timeout:   tcping.userInput.timeout, // 设置超时时间。
	}

	return ni
}

// compareVersions 用于比较 tcping 版本号。
func compareVersions(v1, v2 string) int {
	parts1 := strings.Split(v1, ".")
	parts2 := strings.Split(v2, ".")

	for i := 0; i < len(parts1) && i < len(parts2); i++ {
		n1, _ := strconv.Atoi(parts1[i])
		n2, _ := strconv.Atoi(parts2[i])

		if n1 < n2 {
			return -1
		}
		if n1 > n2 {
			return 1
		}
	}

	// 处理版本号长度不同的情况。
	if len(parts1) < len(parts2) {
		return -1
	}

	if len(parts1) > len(parts2) {
		return 1
	}

	return 0
}

// checkForUpdates 检查是否有更新版本的 tcping。
func checkForUpdates(tcping *tcping) {
	c := github.NewClient(nil)

	/* 同一 IP 的未认证请求每小时限制 60 次。 */
	latestRelease, _, err := c.Repositories.GetLatestRelease(context.Background(), owner, repo)
	if err != nil {
		tcping.printError(T("ErrCheckUpdates", map[string]interface{}{"Error": err.Error()}))
		os.Exit(1)
	}

	reg := `^v?(\d+\.\d+\.\d+)$`
	latestTagName := latestRelease.GetTagName()
	latestVersion := regexp.MustCompile(reg).FindStringSubmatch(latestTagName)

	if len(latestVersion) == 0 {
		tcping.printError(T("ErrCheckUpdatesVersion", map[string]interface{}{"Tag": latestTagName}))
		os.Exit(1)
	}

	comparison := compareVersions(version, latestVersion[1])

	if comparison < 0 {
		tcping.printInfo(T("NewerVersion", map[string]interface{}{"Version": latestVersion[1]}))
		tcping.printInfo(T("UpdateURL"))
		tcping.printInfo("https://github.com/%s/%s/releases/tag/%s",
			owner, repo, latestTagName)
	} else if comparison > 0 {
		tcping.printInfo(T("CurrentNewer", map[string]interface{}{"Current": version, "Latest": latestVersion[1]}))
	} else {
		tcping.printInfo(T("LatestVersion", map[string]interface{}{"Version": version}))
	}

	os.Exit(0)
}

// selectResolvedIP 从解析后的 net.IP 列表中返回一个 IPv4 或 IPv6 地址。
func selectResolvedIP(tcping *tcping, ipAddrs []netip.Addr) netip.Addr {
	var index int
	var ipList []netip.Addr
	var ip netip.Addr

	switch {
	case tcping.userInput.useIPv4:
		for _, ip := range ipAddrs {
			if ip.Is4() {
				ipList = append(ipList, ip)
			}
			// 静态构建（CGO=0）会返回 IPv4 映射的 IPv6 地址。
			if ip.Is4In6() {
				ipList = append(ipList, ip.Unmap())
			}
		}

		if len(ipList) == 0 {
			tcping.printError(T("ErrFailedIPv4", map[string]interface{}{"Hostname": tcping.userInput.hostname}))
			os.Exit(1)
		}

		if len(ipList) > 1 {
			index = rand.Intn(len(ipList))
		} else {
			index = 0
		}

		ip, _ = netip.ParseAddr(ipList[index].Unmap().String())

	case tcping.userInput.useIPv6:
		for _, ip := range ipAddrs {
			if ip.Is6() {
				ipList = append(ipList, ip)
			}
		}

		if len(ipList) == 0 {
			tcping.printError(T("ErrFailedIPv6", map[string]interface{}{"Hostname": tcping.userInput.hostname}))
			os.Exit(1)
		}

		if len(ipList) > 1 {
			index = rand.Intn(len(ipList))
		} else {
			index = 0
		}

		ip, _ = netip.ParseAddr(ipList[index].Unmap().String())

	default:
		if len(ipAddrs) > 1 {
			index = rand.Intn(len(ipAddrs))
		} else {
			index = 0
		}

		ip, _ = netip.ParseAddr(ipAddrs[index].Unmap().String())
	}

	return ip
}

// resolveHostname 使用 1 秒超时来解析主机名。
func resolveHostname(tcping *tcping) netip.Addr {
	ip, err := netip.ParseAddr(tcping.userInput.hostname)
	if err == nil {
		return ip
	}

	ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
	defer cancel()

	ipAddrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", tcping.userInput.hostname)

	// 防止 tcping 在运行一段时间后直接退出。
	if err != nil && (tcping.totalSuccessfulProbes != 0 || tcping.totalUnsuccessfulProbes != 0) {
		return tcping.userInput.ip
	} else if err != nil {
		tcping.printError(T("ErrFailedResolve", map[string]interface{}{"Hostname": tcping.userInput.hostname, "Error": err}))
		os.Exit(1)
	}

	return selectResolvedIP(tcping, ipAddrs)
}

// retryResolveHostname 在失败一定次数后重试解析主机名。
func retryResolveHostname(tcping *tcping) {
	if tcping.ongoingUnsuccessfulProbes >= tcping.userInput.retryHostnameLookupAfter {
		tcping.printRetryingToResolve(tcping.userInput.hostname)
		tcping.userInput.ip = resolveHostname(tcping)
		tcping.ongoingUnsuccessfulProbes = 0
		tcping.retriedHostnameLookups++

		// 此时 hostnameChanges 应该有数据，但这里做一次兜底判断。
		if len(tcping.hostnameChanges) == 0 {
			return
		}

		lastAddr := tcping.hostnameChanges[len(tcping.hostnameChanges)-1].Addr
		if lastAddr != tcping.userInput.ip {
			tcping.hostnameChanges = append(tcping.hostnameChanges, hostnameChange{
				Addr: tcping.userInput.ip,
				When: time.Now(),
			})
		}
	}
}

// newLongestTime 创建 LongestTime 结构体。
func newLongestTime(startTime time.Time, duration time.Duration) longestTime {
	return longestTime{
		start:    startTime,
		end:      startTime.Add(duration),
		duration: duration,
	}
}

// calcMinAvgMaxRttTime 计算 RTT 的最小、平均与最大值。
func calcMinAvgMaxRttTime(timeArr []float32) rttResult {
	var sum float32
	var result rttResult

	arrLen := len(timeArr)
	// rttResults.min = ^uint(0.0)
	if arrLen > 0 {
		result.min = timeArr[0]
	}

	for i := 0; i < arrLen; i++ {
		sum += timeArr[i]

		if timeArr[i] > result.max {
			result.max = timeArr[i]
		}

		if timeArr[i] < result.min {
			result.min = timeArr[i]
		}
	}

	if arrLen > 0 {
		result.hasResults = true
		result.average = sum / float32(arrLen)
	}

	return result
}

// calcLongestUptime 计算最长在线时长并写入 tcpStats。
func calcLongestUptime(tcping *tcping, duration time.Duration) {
	if tcping.startOfUptime.IsZero() || duration == 0 {
		return
	}

	longestUptime := newLongestTime(tcping.startOfUptime, duration)

	// 说明这是第一次调用该函数。
	if tcping.longestUptime.end.IsZero() {
		tcping.longestUptime = longestUptime
		return
	}

	if longestUptime.duration >= tcping.longestUptime.duration {
		tcping.longestUptime = longestUptime
	}
}

// calcLongestDowntime 计算最长离线时长并写入 tcpStats。
func calcLongestDowntime(tcping *tcping, duration time.Duration) {
	if tcping.startOfDowntime.IsZero() || duration == 0 {
		return
	}

	longestDowntime := newLongestTime(tcping.startOfDowntime, duration)

	// 说明这是第一次调用该函数。
	if tcping.longestDowntime.end.IsZero() {
		tcping.longestDowntime = longestDowntime
		return
	}

	if longestDowntime.duration >= tcping.longestDowntime.duration {
		tcping.longestDowntime = longestDowntime
	}
}

// nanoToMillisecond 将纳秒转换为毫秒数。
// 不能使用 duration.Milliseconds()，因为它会丢失小数部分并返回 int。
func nanoToMillisecond(nano int64) float32 {
	return float32(nano) / float32(time.Millisecond)
}

// secondsToDuration 将以秒（浮点数）表示的值转换为 time.Duration。
func secondsToDuration(seconds float64) time.Duration {
	return time.Duration(1000*seconds) * time.Millisecond
}

// maxDuration 是对 math.Max 的 time.Duration 实现。
// 返回 x 或 y 中更长的时长。
func maxDuration(x, y time.Duration) time.Duration {
	if x > y {
		return x
	}
	return y
}

// handleConnError 处理探测失败。
func (t *tcping) handleConnError(connTime time.Time, elapsed time.Duration) {
	if !t.destWasDown {
		t.startOfDowntime = connTime
		uptime := t.startOfDowntime.Sub(t.startOfUptime)
		calcLongestUptime(t, uptime)
		t.startOfUptime = time.Time{}
		t.destWasDown = true
	}

	t.totalDowntime += elapsed
	t.lastUnsuccessfulProbe = connTime
	t.totalUnsuccessfulProbes++
	t.ongoingUnsuccessfulProbes++

	t.printProbeFail(
		t.userInput,
		t.ongoingUnsuccessfulProbes,
	)
}

// handleConnSuccess 处理探测成功。
func (t *tcping) handleConnSuccess(sourceAddr string, rtt float32, connTime time.Time, elapsed time.Duration) {
	if t.destWasDown {
		t.startOfUptime = connTime
		downtime := t.startOfUptime.Sub(t.startOfDowntime)
		calcLongestDowntime(t, downtime)
		t.printTotalDownTime(downtime)
		t.startOfDowntime = time.Time{}
		t.destWasDown = false
		t.ongoingUnsuccessfulProbes = 0
		t.ongoingSuccessfulProbes = 0
	}

	if t.startOfUptime.IsZero() {
		t.startOfUptime = connTime
	}

	t.totalUptime += elapsed
	t.lastSuccessfulProbe = connTime
	t.totalSuccessfulProbes++
	t.ongoingSuccessfulProbes++
	t.rtt = append(t.rtt, rtt)

	if !t.userInput.showFailuresOnly {
		t.printProbeSuccess(
			sourceAddr,
			t.userInput,
			t.ongoingSuccessfulProbes,
			rtt,
		)
	}
}

// tcpProbe 以 TCP 方式探测主机。
func tcpProbe(tcping *tcping) {
	var err error
	var conn net.Conn
	connStart := time.Now()

	if tcping.userInput.networkInterface.use {
		// dialer 已包含超时时间。
		conn, err = tcping.userInput.networkInterface.dialer.Dial("tcp", tcping.userInput.networkInterface.remoteAddr.String())
	} else {
		ipAndPort := netip.AddrPortFrom(tcping.userInput.ip, tcping.userInput.port)
		conn, err = net.DialTimeout("tcp", ipAndPort.String(), tcping.userInput.timeout)
	}

	connDuration := time.Since(connStart)
	rtt := nanoToMillisecond(connDuration.Nanoseconds())

	elapsed := maxDuration(connDuration, tcping.userInput.intervalBetweenProbes)

	if err != nil {
		tcping.handleConnError(connStart, elapsed)
	} else {
		tcping.handleConnSuccess(conn.LocalAddr().String(), rtt, connStart, elapsed)
		conn.Close()
	}
	<-tcping.ticker.C
}
