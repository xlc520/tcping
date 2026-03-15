// statsprinter.go 包含打印信息的逻辑
package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"time"

	"github.com/gookit/color"
)

const (
	timeFormat = "2006-01-02 15:04:05"
	hourFormat = "15:04:05"
)

// 标记：彩色打印器

var (
	colorYellow      = color.Yellow.Printf
	colorGreen       = color.Green.Printf
	colorRed         = color.Red.Printf
	colorCyan        = color.Cyan.Printf
	colorLightYellow = color.LightYellow.Printf
	colorLightBlue   = color.FgLightBlue.Printf
	colorLightGreen  = color.LightGreen.Printf
	colorLightCyan   = color.LightCyan.Printf
)

type colorPrinter struct {
	showTimestamp *bool
}

// newColorPrinter 创建彩色打印器。
func newColorPrinter(showTimestamp *bool) *colorPrinter {
	return &colorPrinter{showTimestamp: showTimestamp}
}

// printStart 在开始探测前打印初始消息。
func (p *colorPrinter) printStart(hostname string, port uint16) {
	colorLightCyan("%s\n", T("TCPinging", map[string]interface{}{"Hostname": hostname, "Port": port}))
}

// printStatistics 打印统计信息。
func (p *colorPrinter) printStatistics(t tcping) {
	totalPackets := t.totalSuccessfulProbes + t.totalUnsuccessfulProbes
	packetLoss := (float32(t.totalUnsuccessfulProbes) / float32(totalPackets)) * 100

	if math.IsNaN(float64(packetLoss)) {
		packetLoss = 0
	}

	/* 通用统计 */
	if !t.destIsIP {
		colorYellow("\n%s\n", T("StatsHeaderHostname", map[string]interface{}{"Hostname": t.userInput.hostname, "IP": t.userInput.ip}))
	} else {
		colorYellow("\n%s\n", T("StatsHeaderIP", map[string]interface{}{"Hostname": t.userInput.hostname}))
	}
	colorYellow("%s", T("ProbesTransmitted", map[string]interface{}{"Total": totalPackets, "Port": t.userInput.port, "Received": t.totalSuccessfulProbes}))

	/* 丢包统计 */
	if packetLoss == 0 {
		colorGreen("%.2f%%", packetLoss)
	} else if packetLoss > 0 && packetLoss <= 30 {
		colorLightYellow("%.2f%%", packetLoss)
	} else {
		colorRed("%.2f%%", packetLoss)
	}

	colorYellow("%s\n", T("PacketLoss"))

	if t.userInput.verbose {
		/* 成功探测统计 */
		colorYellow("%s", T("SuccessfulProbes"))
		colorGreen("%d\n", t.totalSuccessfulProbes)

		/* 失败探测统计 */
		colorYellow("%s", T("UnsuccessfulProbes"))
		colorRed("%d\n", t.totalUnsuccessfulProbes)

		colorYellow("%s", T("LastSuccessfulProbe"))
		if t.lastSuccessfulProbe.IsZero() {
			colorRed("%s\n", T("NeverSucceeded"))
		} else {
			colorGreen("%v\n", t.lastSuccessfulProbe.Format(timeFormat))
		}

		colorYellow("%s", T("LastUnsuccessfulProbe"))
		if t.lastUnsuccessfulProbe.IsZero() {
			colorGreen("%s\n", T("NeverFailed"))
		} else {
			colorRed("%v\n", t.lastUnsuccessfulProbe.Format(timeFormat))
		}

		/* 在线与离线统计 */
		colorYellow("%s", T("TotalUptime"))
		colorGreen("  %s\n", durationToString(t.totalUptime))
		colorYellow("%s", T("TotalDowntime"))
		colorRed("%s\n", durationToString(t.totalDowntime))

		/* 最长在线统计 */
		if t.longestUptime.duration != 0 {
			uptime := durationToString(t.longestUptime.duration)

			colorYellow("%s", T("LongestConsecutiveUptime"))
			colorGreen("%v ", uptime)
			colorYellow("%s", T("From"))
			colorLightBlue("%v ", t.longestUptime.start.Format(timeFormat))
			colorYellow("%s", T("To"))
			colorLightBlue("%v\n", t.longestUptime.end.Format(timeFormat))
		}

		/* 最长离线统计 */
		if t.longestDowntime.duration != 0 {
			downtime := durationToString(t.longestDowntime.duration)

			colorYellow("%s", T("LongestConsecutiveDowntime"))
			colorRed("%v ", downtime)
			colorYellow("%s", T("From"))
			colorLightBlue("%v ", t.longestDowntime.start.Format(timeFormat))
			colorYellow("%s", T("To"))
			colorLightBlue("%v\n", t.longestDowntime.end.Format(timeFormat))
		}

		/* 解析重试统计 */
		if !t.destIsIP {
			colorYellow("%s", T("RetriedResolveHostname"))
			colorRed("%d", t.retriedHostnameLookups)
			colorYellow("%s\n", T("Times"))

			if len(t.hostnameChanges) >= 2 {
				colorYellow("%s\n", T("IPAddressChanges"))
				for i := 0; i < len(t.hostnameChanges)-1; i++ {
					colorYellow("%s", T("IPChangeFrom"))
					colorRed(t.hostnameChanges[i].Addr.String())
					colorYellow(" %s", T("To"))
					colorGreen(t.hostnameChanges[i+1].Addr.String())
					colorYellow(" %s", T("At"))
					colorLightBlue("%v\n", t.hostnameChanges[i+1].When.Format(timeFormat))
				}
			}
		}
	}

	if t.rttResults.hasResults {
		colorYellow("%s", T("RttLabel"))
		colorGreen("%s", T("RttMin"))
		colorYellow("/")
		colorCyan("%s", T("RttAvg"))
		colorYellow("/")
		colorRed("%s: ", T("RttMax"))
		colorGreen("%.3f", t.rttResults.min)
		colorYellow("/")
		colorCyan("%.3f", t.rttResults.average)
		colorYellow("/")
		colorRed("%.3f", t.rttResults.max)
		colorYellow("%s\n", T("RttMs"))
	}

	colorYellow("%s\n", T("StatsSeparator"))
	colorYellow("%s\n", T("StartedAt", map[string]interface{}{"Time": t.startTime.Format(timeFormat)}))

	/* 如果程序未终止，则无需显示结束时间 */
	if !t.endTime.IsZero() {
		colorYellow("%s\n", T("EndedAt", map[string]interface{}{"Time": t.endTime.Format(timeFormat)}))
	}

	durationTime := time.Time{}.Add(t.totalDowntime + t.totalUptime)
	colorYellow("%s\n\n", T("DurationHHMMSS", map[string]interface{}{"Duration": durationTime.Format(hourFormat)}))
}

// printProbeSuccess 打印一次成功探测结果。
func (p *colorPrinter) printProbeSuccess(sourceAddr string, userInput userInput, streak uint, rtt float32) {
	data := probeSuccessData(sourceAddr, userInput, streak, rtt)
	msg := formatProbeSuccess(data, userInput)
	timestamp := ""
	if *p.showTimestamp {
		timestamp = time.Now().Format(timeFormat) + " "
	}
	colorLightGreen("%s%s\n", timestamp, msg)
}

// printProbeFail 打印一次失败探测结果。
func (p *colorPrinter) printProbeFail(userInput userInput, streak uint) {
	msg := formatProbeFail(userInput, streak)
	timestamp := ""
	if *p.showTimestamp {
		timestamp = time.Now().Format(timeFormat) + " "
	}
	colorRed("%s%s\n", timestamp, msg)
}

// printTotalDownTime 打印一次总离线时长。
func (p *colorPrinter) printTotalDownTime(downtime time.Duration) {
	colorYellow("%s\n", T("NoResponseReceived", map[string]interface{}{"Duration": durationToString(downtime)}))
}

// printRetryingToResolve 打印重试解析主机名的提示。
func (p *colorPrinter) printRetryingToResolve(hostname string) {
	colorLightYellow("%s\n", T("RetryingResolve", map[string]interface{}{"Hostname": hostname}))
}

// printInfo 打印提示信息。
func (p *colorPrinter) printInfo(format string, args ...any) {
	colorLightBlue(format+"\n", args...)
}

// printError 打印错误信息。
func (p *colorPrinter) printError(format string, args ...any) {
	colorRed(format+"\n", args...)
}

// printVersion 打印版本信息。
func (p *colorPrinter) printVersion() {
	colorGreen("%s\n", T("Version", map[string]interface{}{"Version": version}))
}

// 标记：纯文本打印器

type plainPrinter struct {
	showTimestamp *bool
}

// newPlainPrinter 创建纯文本打印器。
func newPlainPrinter(showTimestamp *bool) *plainPrinter {
	return &plainPrinter{showTimestamp: showTimestamp}
}

// printStart 在开始探测前打印初始消息。
func (p *plainPrinter) printStart(hostname string, port uint16) {
	fmt.Printf("%s\n", T("TCPinging", map[string]interface{}{"Hostname": hostname, "Port": port}))
}

// printStatistics 打印统计信息。
func (p *plainPrinter) printStatistics(t tcping) {
	totalPackets := t.totalSuccessfulProbes + t.totalUnsuccessfulProbes
	packetLoss := (float32(t.totalUnsuccessfulProbes) / float32(totalPackets)) * 100

	if math.IsNaN(float64(packetLoss)) {
		packetLoss = 0
	}

	/* 通用统计 */
	if !t.destIsIP {
		fmt.Printf("\n%s\n", T("StatsHeaderHostname", map[string]interface{}{"Hostname": t.userInput.hostname, "IP": t.userInput.ip}))
	} else {
		fmt.Printf("\n%s\n", T("StatsHeaderIP", map[string]interface{}{"Hostname": t.userInput.hostname}))
	}
	fmt.Printf("%s", T("ProbesTransmitted", map[string]interface{}{"Total": totalPackets, "Port": t.userInput.port, "Received": t.totalSuccessfulProbes}))

	/* 丢包统计 */
	fmt.Printf("%.2f%%%s\n", packetLoss, T("PacketLoss"))

	if t.userInput.verbose {
		/* 成功探测统计 */
		fmt.Printf("%s%d\n", T("SuccessfulProbes"), t.totalSuccessfulProbes)

		/* 失败探测统计 */
		fmt.Printf("%s%d\n", T("UnsuccessfulProbes"), t.totalUnsuccessfulProbes)

		fmt.Printf("%s", T("LastSuccessfulProbe"))
		if t.lastSuccessfulProbe.IsZero() {
			fmt.Printf("%s\n", T("NeverSucceeded"))
		} else {
			fmt.Printf("%v\n", t.lastSuccessfulProbe.Format(timeFormat))
		}

		fmt.Printf("%s", T("LastUnsuccessfulProbe"))
		if t.lastUnsuccessfulProbe.IsZero() {
			fmt.Printf("%s\n", T("NeverFailed"))
		} else {
			fmt.Printf("%v\n", t.lastUnsuccessfulProbe.Format(timeFormat))
		}

		/* 在线与离线统计 */
		fmt.Printf("%s%s\n", T("TotalUptime"), durationToString(t.totalUptime))
		fmt.Printf("%s%s\n", T("TotalDowntime"), durationToString(t.totalDowntime))

		/* 最长在线统计 */
		if t.longestUptime.duration != 0 {
			uptime := durationToString(t.longestUptime.duration)

			fmt.Printf("%s", T("LongestConsecutiveUptime"))
			fmt.Printf("%v ", uptime)
			fmt.Printf("%s%v ", T("From"), t.longestUptime.start.Format(timeFormat))
			fmt.Printf("%s%v\n", T("To"), t.longestUptime.end.Format(timeFormat))
		}

		/* 最长离线统计 */
		if t.longestDowntime.duration != 0 {
			downtime := durationToString(t.longestDowntime.duration)

			fmt.Printf("%s%v ", T("LongestConsecutiveDowntime"), downtime)
			fmt.Printf("%s%v ", T("From"), t.longestDowntime.start.Format(timeFormat))
			fmt.Printf("%s%v\n", T("To"), t.longestDowntime.end.Format(timeFormat))
		}

		/* 解析重试统计 */
		if !t.destIsIP {
			fmt.Printf("%s%d%s\n", T("RetriedResolveHostname"), t.retriedHostnameLookups, T("Times"))

			if len(t.hostnameChanges) >= 2 {
				fmt.Printf("%s\n", T("IPAddressChanges"))
				for i := 0; i < len(t.hostnameChanges)-1; i++ {
					fmt.Printf("%s%s", T("IPChangeFrom"), t.hostnameChanges[i].Addr.String())
					fmt.Printf(" %s%s", T("To"), t.hostnameChanges[i+1].Addr.String())
					fmt.Printf(" %s%v\n", T("At"), t.hostnameChanges[i+1].When.Format(timeFormat))
				}
			}
		}
	}

	if t.rttResults.hasResults {
		fmt.Printf("%s%s/%s/%s: ", T("RttLabel"), T("RttMin"), T("RttAvg"), T("RttMax"))
		fmt.Printf("%.3f/%.3f/%.3f%s\n", t.rttResults.min, t.rttResults.average, t.rttResults.max, T("RttMs"))
	}

	fmt.Printf("%s\n", T("StatsSeparator"))
	fmt.Printf("%s\n", T("StartedAt", map[string]interface{}{"Time": t.startTime.Format(timeFormat)}))

	/* 如果程序未终止，则无需显示结束时间 */
	if !t.endTime.IsZero() {
		fmt.Printf("%s\n", T("EndedAt", map[string]interface{}{"Time": t.endTime.Format(timeFormat)}))
	}

	durationTime := time.Time{}.Add(t.totalDowntime + t.totalUptime)
	fmt.Printf("%s\n\n", T("DurationHHMMSS", map[string]interface{}{"Duration": durationTime.Format(hourFormat)}))
}

// printProbeSuccess 打印一次成功探测结果。
func (p *plainPrinter) printProbeSuccess(sourceAddr string, userInput userInput, streak uint, rtt float32) {
	data := probeSuccessData(sourceAddr, userInput, streak, rtt)
	msg := formatProbeSuccess(data, userInput)
	timestamp := ""
	if *p.showTimestamp {
		timestamp = time.Now().Format(timeFormat) + " "
	}
	fmt.Printf("%s%s\n", timestamp, msg)
}

// printProbeFail 打印一次失败探测结果。
func (p *plainPrinter) printProbeFail(userInput userInput, streak uint) {
	msg := formatProbeFail(userInput, streak)
	timestamp := ""
	if *p.showTimestamp {
		timestamp = time.Now().Format(timeFormat) + " "
	}
	fmt.Printf("%s%s\n", timestamp, msg)
}

// printTotalDownTime 打印一次总离线时长。
func (p *plainPrinter) printTotalDownTime(downtime time.Duration) {
	fmt.Printf("%s\n", T("NoResponseReceived", map[string]interface{}{"Duration": durationToString(downtime)}))
}

// printRetryingToResolve 打印重试解析主机名的提示。
func (p *plainPrinter) printRetryingToResolve(hostname string) {
	fmt.Printf("%s\n", T("RetryingResolve", map[string]interface{}{"Hostname": hostname}))
}

// printInfo 打印提示信息。
func (p *plainPrinter) printInfo(format string, args ...any) {
	fmt.Printf(format+"\n", args...)
}

// printError 打印错误信息。
func (p *plainPrinter) printError(format string, args ...any) {
	fmt.Printf(format+"\n", args...)
}

// printVersion 打印版本信息。
func (p *plainPrinter) printVersion() {
	fmt.Printf("%s\n", T("Version", map[string]interface{}{"Version": version}))
}

// 标记：JSON 打印器

type jsonPrinter struct {
	e *json.Encoder
}

// newJSONPrinter 创建 JSON 打印器。
func newJSONPrinter(withIndent bool) *jsonPrinter {
	encoder := json.NewEncoder(os.Stdout)
	if withIndent {
		encoder.SetIndent("", "\t")
	}
	return &jsonPrinter{e: encoder}
}

// print 是对 p.e.Encode 的小型辅助方法，并会设置 data.Timestamp 为 Now()。
func (p *jsonPrinter) print(data JSONData) {
	data.Timestamp = time.Now()
	p.e.Encode(data)
}

// JSONEventType 是特殊类型，与打印器接口中的方法一一对应，便于自动化工具识别事件类型。
type JSONEventType string

const (
	// startEvent 是 [printStart] 方法的事件类型。
	startEvent JSONEventType = "start"
	// probeEvent 是 [printProbeSuccess] 与 [printProbeFail] 共有的事件类型。
	probeEvent JSONEventType = "probe"
	// retryEvent 是 [printRetryingToResolve] 方法的事件类型。
	retryEvent JSONEventType = "retry"
	// retrySuccessEvent 是 [printTotalDowntime] 方法的事件类型。
	retrySuccessEvent JSONEventType = "retry-success"
	// statisticsEvent 是 [printStatistics] 方法的事件类型。
	statisticsEvent JSONEventType = "statistics"
	// infoEvent 是 [printInfo] 方法的事件类型。
	infoEvent JSONEventType = "info"
	// versionEvent 是 [printVersion] 方法的事件类型。
	versionEvent JSONEventType = "version"
	// errorEvent 是 [printError] 方法的事件类型。
	errorEvent JSONEventType = "error"
)

// JSONData 包含 JSON 输出可能使用的全部字段。
// 由于单个事件通常只包含部分字段，其余字段会在输出中省略。
type JSONData struct {
	// Type 是必填字段，表示消息/事件类型。
	Type JSONEventType `json:"type"`
	// Message 包含可读消息文本。
	Message string `json:"message"`
	// Timestamp 表示消息发送的时间。
	Timestamp time.Time `json:"timestamp"`

	// 以下为可选字段。

	Addr                 string           `json:"addr,omitempty"`
	LocalAddr            string           `json:"local_address,omitempty"`
	Hostname             string           `json:"hostname,omitempty"`
	HostnameResolveTries uint             `json:"hostname_resolve_tries,omitempty"`
	HostnameChanges      []hostnameChange `json:"hostname_changes,omitempty"`
	DestIsIP             *bool            `json:"dst_is_ip,omitempty"`
	Port                 uint16           `json:"port,omitempty"`
	Rtt                  float32          `json:"time,omitempty"`

	// Success 来自探测消息，表示请求是否成功。
	// 使用指针是为了在 success=false 时仍可输出，但非探测消息需要省略该字段。
	Success *bool `json:"success,omitempty"`

	// Latency 表示成功探测的延迟（毫秒）。
	Latency float32 `json:"latency,omitempty"`

	// LatencyMin 是统计事件中的最小延迟。
	//
	// 使用字符串是为了固定为 3 位小数，避免额外计算。
	LatencyMin string `json:"latency_min,omitempty"`
	// LatencyAvg 是统计事件中的平均延迟。
	//
	// 使用字符串是为了固定为 3 位小数，避免额外计算。
	LatencyAvg string `json:"latency_avg,omitempty"`
	// LatencyMax 是统计事件中的最大延迟。
	//
	// 使用字符串是为了固定为 3 位小数，避免额外计算。
	LatencyMax string `json:"latency_max,omitempty"`

	// TotalDuration 表示程序运行的总秒数。
	//
	// 使用字符串是为了固定为 3 位小数，避免额外计算。
	TotalDuration string `json:"total_duration,omitempty"`
	// StartTimestamp 用作统计消息的总时长起点。
	StartTimestamp *time.Time `json:"start_timestamp,omitempty"`
	// EndTimestamp 用作统计消息的总时长终点。
	EndTimestamp *time.Time `json:"end_timestamp,omitempty"`

	LastSuccessfulProbe   *time.Time `json:"last_successful_probe,omitempty"`
	LastUnsuccessfulProbe *time.Time `json:"last_unsuccessful_probe,omitempty"`

	// LongestUptime 表示最长在线秒数。
	//
	// 使用字符串是为了固定为 3 位小数，避免额外计算。
	LongestUptime      string     `json:"longest_uptime,omitempty"`
	LongestUptimeEnd   *time.Time `json:"longest_uptime_end,omitempty"`
	LongestUptimeStart *time.Time `json:"longest_uptime_start,omitempty"`

	// LongestDowntime 表示最长离线秒数。
	//
	// 使用字符串是为了固定为 3 位小数，避免额外计算。
	LongestDowntime      string     `json:"longest_downtime,omitempty"`
	LongestDowntimeEnd   *time.Time `json:"longest_downtime_end,omitempty"`
	LongestDowntimeStart *time.Time `json:"longest_downtime_start,omitempty"`

	// TotalPacketLoss 表示丢包率（百分比）。
	//
	// 使用字符串是为了固定为 3 位小数，避免额外计算。
	TotalPacketLoss         string `json:"total_packet_loss,omitempty"`
	TotalPackets            uint   `json:"total_packets,omitempty"`
	TotalSuccessfulProbes   uint   `json:"total_successful_probes,omitempty"`
	TotalUnsuccessfulProbes uint   `json:"total_unsuccessful_probes,omitempty"`
	// TotalUptime 表示总在线秒数。
	TotalUptime float64 `json:"total_uptime,omitempty"`
	// TotalDowntime 表示总离线秒数。
	TotalDowntime float64 `json:"total_downtime,omitempty"`
}

// printStart 在开始探测前打印初始消息。
func (p *jsonPrinter) printStart(hostname string, port uint16) {
	p.print(JSONData{
		Type:     startEvent,
		Message:  T("TCPinging", map[string]interface{}{"Hostname": hostname, "Port": port}),
		Hostname: hostname,
		Port:     port,
	})
}

// printProbeSuccess 按 JSON 格式打印成功探测结果。
func (p *jsonPrinter) printProbeSuccess(sourceAddr string, userInput userInput, streak uint, rtt float32) {
	var (
		// 用于 *bool 字段。
		f    = false
		t    = true
		data = JSONData{
			Type:                  probeEvent,
			Hostname:              userInput.hostname,
			Addr:                  userInput.ip.String(),
			Port:                  userInput.port,
			Rtt:                   rtt,
			DestIsIP:              &t,
			Success:               &t,
			TotalSuccessfulProbes: streak,
		}
	)
	if userInput.showSourceAddress {
		data.LocalAddr = sourceAddr
	}

	d := map[string]interface{}{
		"IP":     userInput.ip.String(),
		"Port":   userInput.port,
		"RTT":    fmt.Sprintf("%.3f", rtt),
		"Source": sourceAddr,
	}

	if userInput.hostname != "" {
		data.DestIsIP = &f
		d["Hostname"] = userInput.hostname
		if userInput.showSourceAddress {
			data.Message = T("JsonReplyFromHostnameWithSource", d)
		} else {
			data.Message = T("JsonReplyFromHostname", d)
		}
	} else {
		if userInput.showSourceAddress {
			data.Message = T("JsonReplyFromIPWithSource", d)
		} else {
			data.Message = T("JsonReplyFromIP", d)
		}
	}

	p.print(data)
}

// printProbeFail 按 JSON 格式打印失败探测结果。
func (p *jsonPrinter) printProbeFail(userInput userInput, streak uint) {
	var (
		// 用于 *bool 字段。
		f    = false
		t    = true
		data = JSONData{
			Type:                    probeEvent,
			Hostname:                userInput.hostname,
			Addr:                    userInput.ip.String(),
			Port:                    userInput.port,
			DestIsIP:                &t,
			Success:                 &f,
			TotalUnsuccessfulProbes: streak,
		}
	)

	d := map[string]interface{}{
		"IP":   userInput.ip.String(),
		"Port": userInput.port,
	}

	if userInput.hostname != "" {
		data.DestIsIP = &f
		d["Hostname"] = userInput.hostname
		data.Message = T("JsonNoReplyFromHostname", d)
	} else {
		data.Message = T("JsonNoReplyFromIP", d)
	}

	p.print(data)
}

// printStatistics 在程序退出时打印所有统计信息。
func (p *jsonPrinter) printStatistics(t tcping) {
	data := JSONData{
		Type:     statisticsEvent,
		Message:  T("JsonStatsMessage", map[string]interface{}{"Hostname": t.userInput.hostname}),
		Addr:     t.userInput.ip.String(),
		Hostname: t.userInput.hostname,

		StartTimestamp:          &t.startTime,
		TotalDowntime:           t.totalDowntime.Seconds(),
		TotalPackets:            t.totalSuccessfulProbes + t.totalUnsuccessfulProbes,
		TotalSuccessfulProbes:   t.totalSuccessfulProbes,
		TotalUnsuccessfulProbes: t.totalUnsuccessfulProbes,
		TotalUptime:             t.totalUptime.Seconds(),
	}

	if len(t.hostnameChanges) > 1 {
		data.HostnameChanges = t.hostnameChanges
	}

	loss := (float32(data.TotalUnsuccessfulProbes) / float32(data.TotalPackets)) * 100
	if math.IsNaN(float64(loss)) {
		loss = 0
	}
	data.TotalPacketLoss = fmt.Sprintf("%.2f", loss)

	if !t.lastSuccessfulProbe.IsZero() {
		data.LastSuccessfulProbe = &t.lastSuccessfulProbe
	}
	if !t.lastUnsuccessfulProbe.IsZero() {
		data.LastUnsuccessfulProbe = &t.lastUnsuccessfulProbe
	}

	if t.longestUptime.duration != 0 {
		data.LongestUptime = fmt.Sprintf("%.0f", t.longestUptime.duration.Seconds())
		data.LongestUptimeStart = &t.longestUptime.start
		data.LongestUptimeEnd = &t.longestUptime.end
	}

	if t.longestDowntime.duration != 0 {
		data.LongestDowntime = fmt.Sprintf("%.0f", t.longestDowntime.duration.Seconds())
		data.LongestDowntimeStart = &t.longestDowntime.start
		data.LongestDowntimeEnd = &t.longestDowntime.end
	}

	if !t.destIsIP {
		data.HostnameResolveTries = t.retriedHostnameLookups
	}

	if t.rttResults.hasResults {
		data.LatencyMin = fmt.Sprintf("%.3f", t.rttResults.min)
		data.LatencyAvg = fmt.Sprintf("%.3f", t.rttResults.average)
		data.LatencyMax = fmt.Sprintf("%.3f", t.rttResults.max)
	}

	if !t.endTime.IsZero() {
		data.EndTimestamp = &t.endTime
	}

	totalDuration := t.totalDowntime + t.totalUptime
	data.TotalDuration = fmt.Sprintf("%.0f", totalDuration.Seconds())

	p.print(data)
}

// printTotalDownTime 打印总离线时长（下一次重试成功时）。
func (p *jsonPrinter) printTotalDownTime(downtime time.Duration) {
	p.print(JSONData{
		Type:          retrySuccessEvent,
		Message:       T("JsonNoResponse", map[string]interface{}{"Duration": durationToString(downtime)}),
		TotalDowntime: downtime.Seconds(),
	})
}

// printRetryingToResolve 在失败 n 次后打印重试解析的提示。
func (p *jsonPrinter) printRetryingToResolve(hostname string) {
	p.print(JSONData{
		Type:     retryEvent,
		Message:  T("JsonRetrying", map[string]interface{}{"Hostname": hostname}),
		Hostname: hostname,
	})
}

// printInfo 打印提示信息。
func (p *jsonPrinter) printInfo(format string, args ...any) {
	p.print(JSONData{
		Type:    infoEvent,
		Message: fmt.Sprintf(format, args...),
	})
}

// printError 打印错误信息。
func (p *jsonPrinter) printError(format string, args ...any) {
	p.print(JSONData{
		Type:    errorEvent,
		Message: fmt.Sprintf(format, args...),
	})
}

// printVersion 打印版本信息。
func (p *jsonPrinter) printVersion() {
	p.print(JSONData{
		Type:    versionEvent,
		Message: T("Version", map[string]interface{}{"Version": version}),
	})
}

// 标记：共享辅助方法

// probeSuccessData 为成功探测消息创建模板数据。
func probeSuccessData(sourceAddr string, userInput userInput, streak uint, rtt float32) map[string]interface{} {
	return map[string]interface{}{
		"IP":       userInput.ip.String(),
		"Hostname": userInput.hostname,
		"Port":     userInput.port,
		"Source":   sourceAddr,
		"Streak":   streak,
		"RTT":      fmt.Sprintf("%.3f", rtt),
	}
}

// formatProbeSuccess 返回本地化的成功探测消息。
func formatProbeSuccess(data map[string]interface{}, userInput userInput) string {
	if userInput.hostname != "" {
		if userInput.showSourceAddress {
			return T("ReplyFromHostnameWithSource", data)
		}
		return T("ReplyFromHostname", data)
	}
	if userInput.showSourceAddress {
		return T("ReplyFromIPWithSource", data)
	}
	return T("ReplyFromIP", data)
}

// formatProbeFail 返回本地化的失败探测消息。
func formatProbeFail(userInput userInput, streak uint) string {
	data := map[string]interface{}{
		"IP":       userInput.ip.String(),
		"Hostname": userInput.hostname,
		"Port":     userInput.port,
		"Streak":   streak,
	}
	if userInput.hostname != "" {
		return T("NoReplyFromHostname", data)
	}
	return T("NoReplyFromIP", data)
}

// durationToString 为给定时长生成可读字符串。
func durationToString(duration time.Duration) string {
	hours := int(math.Floor(duration.Hours()))
	if hours > 0 {
		duration -= time.Duration(hours) * time.Hour
	}

	minutes := int(math.Floor(duration.Minutes()))
	if minutes > 0 {
		duration -= time.Duration(minutes) * time.Minute
	}

	seconds := duration.Seconds()
	intSeconds := int(seconds)

	switch {
	// 小时
	case hours >= 2:
		return Tp("DurHours", hours, map[string]interface{}{"Count": hours}) + " " +
			Tp("DurMinutes", minutes, map[string]interface{}{"Count": minutes}) + " " +
			Tp("DurSeconds", intSeconds, map[string]interface{}{"Count": intSeconds})
	case hours == 1 && minutes == 0 && intSeconds == 0:
		return Tp("DurHours", 1, map[string]interface{}{"Count": 1})
	case hours == 1:
		return Tp("DurHours", 1, map[string]interface{}{"Count": 1}) + " " +
			Tp("DurMinutes", minutes, map[string]interface{}{"Count": minutes}) + " " +
			Tp("DurSeconds", intSeconds, map[string]interface{}{"Count": intSeconds})

	// 分钟
	case minutes >= 2:
		return Tp("DurMinutes", minutes, map[string]interface{}{"Count": minutes}) + " " +
			Tp("DurSeconds", intSeconds, map[string]interface{}{"Count": intSeconds})
	case minutes == 1 && intSeconds == 0:
		return Tp("DurMinutes", 1, map[string]interface{}{"Count": 1})
	case minutes == 1:
		return Tp("DurMinutes", 1, map[string]interface{}{"Count": 1}) + " " +
			Tp("DurSeconds", intSeconds, map[string]interface{}{"Count": intSeconds})

	// 秒
	case seconds == 0 || seconds == 1 || (seconds >= 1 && seconds < 1.1):
		return Tp("DurSeconds", 1, map[string]interface{}{"Count": intSeconds})
	case seconds < 1:
		return T("DurSecondsFrac", map[string]interface{}{"Value": fmt.Sprintf("%.1f", seconds)})

	default:
		return Tp("DurSeconds", intSeconds, map[string]interface{}{"Count": intSeconds})
	}
}
