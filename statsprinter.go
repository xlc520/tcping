// statsprinter.go contains the logic for printing information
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

// MARK: COLOR PRINTER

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

func newColorPrinter(showTimestamp *bool) *colorPrinter {
	return &colorPrinter{showTimestamp: showTimestamp}
}

func (p *colorPrinter) printStart(hostname string, port uint16) {
	colorLightCyan("%s\n", T("TCPinging", map[string]interface{}{"Hostname": hostname, "Port": port}))
}

func (p *colorPrinter) printStatistics(t tcping) {
	totalPackets := t.totalSuccessfulProbes + t.totalUnsuccessfulProbes
	packetLoss := (float32(t.totalUnsuccessfulProbes) / float32(totalPackets)) * 100

	if math.IsNaN(float64(packetLoss)) {
		packetLoss = 0
	}

	/* general stats */
	if !t.destIsIP {
		colorYellow("\n%s\n", T("StatsHeaderHostname", map[string]interface{}{"Hostname": t.userInput.hostname, "IP": t.userInput.ip}))
	} else {
		colorYellow("\n%s\n", T("StatsHeaderIP", map[string]interface{}{"Hostname": t.userInput.hostname}))
	}
	colorYellow("%s", T("ProbesTransmitted", map[string]interface{}{"Total": totalPackets, "Port": t.userInput.port, "Received": t.totalSuccessfulProbes}))

	/* packet loss stats */
	if packetLoss == 0 {
		colorGreen("%.2f%%", packetLoss)
	} else if packetLoss > 0 && packetLoss <= 30 {
		colorLightYellow("%.2f%%", packetLoss)
	} else {
		colorRed("%.2f%%", packetLoss)
	}

	colorYellow("%s\n", T("PacketLoss"))

	/* successful packet stats */
	colorYellow("%s", T("SuccessfulProbes"))
	colorGreen("%d\n", t.totalSuccessfulProbes)

	/* unsuccessful packet stats */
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

	/* uptime and downtime stats */
	colorYellow("%s", T("TotalUptime"))
	colorGreen("  %s\n", durationToString(t.totalUptime))
	colorYellow("%s", T("TotalDowntime"))
	colorRed("%s\n", durationToString(t.totalDowntime))

	/* longest uptime stats */
	if t.longestUptime.duration != 0 {
		uptime := durationToString(t.longestUptime.duration)

		colorYellow("%s", T("LongestConsecutiveUptime"))
		colorGreen("%v ", uptime)
		colorYellow("%s", T("From"))
		colorLightBlue("%v ", t.longestUptime.start.Format(timeFormat))
		colorYellow("%s", T("To"))
		colorLightBlue("%v\n", t.longestUptime.end.Format(timeFormat))
	}

	/* longest downtime stats */
	if t.longestDowntime.duration != 0 {
		downtime := durationToString(t.longestDowntime.duration)

		colorYellow("%s", T("LongestConsecutiveDowntime"))
		colorRed("%v ", downtime)
		colorYellow("%s", T("From"))
		colorLightBlue("%v ", t.longestDowntime.start.Format(timeFormat))
		colorYellow("%s", T("To"))
		colorLightBlue("%v\n", t.longestDowntime.end.Format(timeFormat))
	}

	/* resolve retry stats */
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

	/* If the program was not terminated, no need to show the end time */
	if !t.endTime.IsZero() {
		colorYellow("%s\n", T("EndedAt", map[string]interface{}{"Time": t.endTime.Format(timeFormat)}))
	}

	durationTime := time.Time{}.Add(t.totalDowntime + t.totalUptime)
	colorYellow("%s\n\n", T("DurationHHMMSS", map[string]interface{}{"Duration": durationTime.Format(hourFormat)}))
}

func (p *colorPrinter) printProbeSuccess(sourceAddr string, userInput userInput, streak uint, rtt float32) {
	data := probeSuccessData(sourceAddr, userInput, streak, rtt)
	msg := formatProbeSuccess(data, userInput)
	timestamp := ""
	if *p.showTimestamp {
		timestamp = time.Now().Format(timeFormat) + " "
	}
	colorLightGreen("%s%s\n", timestamp, msg)
}

func (p *colorPrinter) printProbeFail(userInput userInput, streak uint) {
	msg := formatProbeFail(userInput, streak)
	timestamp := ""
	if *p.showTimestamp {
		timestamp = time.Now().Format(timeFormat) + " "
	}
	colorRed("%s%s\n", timestamp, msg)
}

func (p *colorPrinter) printTotalDownTime(downtime time.Duration) {
	colorYellow("%s\n", T("NoResponseReceived", map[string]interface{}{"Duration": durationToString(downtime)}))
}

func (p *colorPrinter) printRetryingToResolve(hostname string) {
	colorLightYellow("%s\n", T("RetryingResolve", map[string]interface{}{"Hostname": hostname}))
}

func (p *colorPrinter) printInfo(format string, args ...any) {
	colorLightBlue(format+"\n", args...)
}

func (p *colorPrinter) printError(format string, args ...any) {
	colorRed(format+"\n", args...)
}

func (p *colorPrinter) printVersion() {
	colorGreen("%s\n", T("Version", map[string]interface{}{"Version": version}))
}

// MARK: PLAIN PRINTER

type plainPrinter struct {
	showTimestamp *bool
}

func newPlainPrinter(showTimestamp *bool) *plainPrinter {
	return &plainPrinter{showTimestamp: showTimestamp}
}

func (p *plainPrinter) printStart(hostname string, port uint16) {
	fmt.Printf("%s\n", T("TCPinging", map[string]interface{}{"Hostname": hostname, "Port": port}))
}

func (p *plainPrinter) printStatistics(t tcping) {
	totalPackets := t.totalSuccessfulProbes + t.totalUnsuccessfulProbes
	packetLoss := (float32(t.totalUnsuccessfulProbes) / float32(totalPackets)) * 100

	if math.IsNaN(float64(packetLoss)) {
		packetLoss = 0
	}

	/* general stats */
	if !t.destIsIP {
		fmt.Printf("\n%s\n", T("StatsHeaderHostname", map[string]interface{}{"Hostname": t.userInput.hostname, "IP": t.userInput.ip}))
	} else {
		fmt.Printf("\n%s\n", T("StatsHeaderIP", map[string]interface{}{"Hostname": t.userInput.hostname}))
	}
	fmt.Printf("%s", T("ProbesTransmitted", map[string]interface{}{"Total": totalPackets, "Port": t.userInput.port, "Received": t.totalSuccessfulProbes}))

	/* packet loss stats */
	fmt.Printf("%.2f%%%s\n", packetLoss, T("PacketLoss"))

	/* successful packet stats */
	fmt.Printf("%s%d\n", T("SuccessfulProbes"), t.totalSuccessfulProbes)

	/* unsuccessful packet stats */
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

	/* uptime and downtime stats */
	fmt.Printf("%s%s\n", T("TotalUptime"), durationToString(t.totalUptime))
	fmt.Printf("%s%s\n", T("TotalDowntime"), durationToString(t.totalDowntime))

	/* longest uptime stats */
	if t.longestUptime.duration != 0 {
		uptime := durationToString(t.longestUptime.duration)

		fmt.Printf("%s", T("LongestConsecutiveUptime"))
		fmt.Printf("%v ", uptime)
		fmt.Printf("%s%v ", T("From"), t.longestUptime.start.Format(timeFormat))
		fmt.Printf("%s%v\n", T("To"), t.longestUptime.end.Format(timeFormat))
	}

	/* longest downtime stats */
	if t.longestDowntime.duration != 0 {
		downtime := durationToString(t.longestDowntime.duration)

		fmt.Printf("%s%v ", T("LongestConsecutiveDowntime"), downtime)
		fmt.Printf("%s%v ", T("From"), t.longestDowntime.start.Format(timeFormat))
		fmt.Printf("%s%v\n", T("To"), t.longestDowntime.end.Format(timeFormat))
	}

	/* resolve retry stats */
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

	if t.rttResults.hasResults {
		fmt.Printf("%s%s/%s/%s: ", T("RttLabel"), T("RttMin"), T("RttAvg"), T("RttMax"))
		fmt.Printf("%.3f/%.3f/%.3f%s\n", t.rttResults.min, t.rttResults.average, t.rttResults.max, T("RttMs"))
	}

	fmt.Printf("%s\n", T("StatsSeparator"))
	fmt.Printf("%s\n", T("StartedAt", map[string]interface{}{"Time": t.startTime.Format(timeFormat)}))

	/* If the program was not terminated, no need to show the end time */
	if !t.endTime.IsZero() {
		fmt.Printf("%s\n", T("EndedAt", map[string]interface{}{"Time": t.endTime.Format(timeFormat)}))
	}

	durationTime := time.Time{}.Add(t.totalDowntime + t.totalUptime)
	fmt.Printf("%s\n\n", T("DurationHHMMSS", map[string]interface{}{"Duration": durationTime.Format(hourFormat)}))
}

func (p *plainPrinter) printProbeSuccess(sourceAddr string, userInput userInput, streak uint, rtt float32) {
	data := probeSuccessData(sourceAddr, userInput, streak, rtt)
	msg := formatProbeSuccess(data, userInput)
	timestamp := ""
	if *p.showTimestamp {
		timestamp = time.Now().Format(timeFormat) + " "
	}
	fmt.Printf("%s%s\n", timestamp, msg)
}

func (p *plainPrinter) printProbeFail(userInput userInput, streak uint) {
	msg := formatProbeFail(userInput, streak)
	timestamp := ""
	if *p.showTimestamp {
		timestamp = time.Now().Format(timeFormat) + " "
	}
	fmt.Printf("%s%s\n", timestamp, msg)
}

func (p *plainPrinter) printTotalDownTime(downtime time.Duration) {
	fmt.Printf("%s\n", T("NoResponseReceived", map[string]interface{}{"Duration": durationToString(downtime)}))
}

func (p *plainPrinter) printRetryingToResolve(hostname string) {
	fmt.Printf("%s\n", T("RetryingResolve", map[string]interface{}{"Hostname": hostname}))
}

func (p *plainPrinter) printInfo(format string, args ...any) {
	fmt.Printf(format+"\n", args...)
}

func (p *plainPrinter) printError(format string, args ...any) {
	fmt.Printf(format+"\n", args...)
}

func (p *plainPrinter) printVersion() {
	fmt.Printf("%s\n", T("Version", map[string]interface{}{"Version": version}))
}

// MARK: JSON PRINTER

type jsonPrinter struct {
	e *json.Encoder
}

func newJSONPrinter(withIndent bool) *jsonPrinter {
	encoder := json.NewEncoder(os.Stdout)
	if withIndent {
		encoder.SetIndent("", "\t")
	}
	return &jsonPrinter{e: encoder}
}

// print is a little helper method for p.e.Encode.
// at also sets data.Timestamp to Now().
func (p *jsonPrinter) print(data JSONData) {
	data.Timestamp = time.Now()
	p.e.Encode(data)
}

// JSONEventType is a special type, each for each method
// in the printer interface so that automatic tools
// can understand what kind of an event they've received.
type JSONEventType string

const (
	// startEvent is an event type for [printStart] method.
	startEvent JSONEventType = "start"
	// probeEvent is a general event type for both
	// [printProbeSuccess] and [printProbeFail].
	probeEvent JSONEventType = "probe"
	// retryEvent is an event type for [printRetryingToResolve] method.
	retryEvent JSONEventType = "retry"
	// retrySuccessEvent is an event type for [printTotalDowntime] method.
	retrySuccessEvent JSONEventType = "retry-success"
	// statisticsEvent is a event type for [printStatistics] method.
	statisticsEvent JSONEventType = "statistics"
	// infoEvent is a event type for [printInfo] method.
	infoEvent JSONEventType = "info"
	// versionEvent is a event type for [printVersion] method.
	versionEvent JSONEventType = "version"
	// errorEvent is a event type for [printError] method.
	errorEvent JSONEventType = "error"
)

// JSONData contains all possible fields for JSON output.
// Because one event usually contains only a subset of fields,
// other fields will be omitted in the output.
type JSONData struct {
	// Type is a mandatory field that specifies type of a message/event.
	Type JSONEventType `json:"type"`
	// Message contains a human-readable message.
	Message string `json:"message"`
	// Timestamp contains data when a message was sent.
	Timestamp time.Time `json:"timestamp"`

	// Optional fields below

	Addr                 string           `json:"addr,omitempty"`
	LocalAddr            string           `json:"local_address,omitempty"`
	Hostname             string           `json:"hostname,omitempty"`
	HostnameResolveTries uint             `json:"hostname_resolve_tries,omitempty"`
	HostnameChanges      []hostnameChange `json:"hostname_changes,omitempty"`
	DestIsIP             *bool            `json:"dst_is_ip,omitempty"`
	Port                 uint16           `json:"port,omitempty"`
	Rtt                  float32          `json:"time,omitempty"`

	// Success is a special field from probe messages, containing information
	// whether request was successful or not.
	// It's a pointer on purpose, otherwise success=false will be omitted,
	// but we still need to omit it for non-probe messages.
	Success *bool `json:"success,omitempty"`

	// Latency in ms for a successful probe messages.
	Latency float32 `json:"latency,omitempty"`

	// LatencyMin is a latency stat for the stats event.
	//
	// It's a string on purpose, as we'd like to have exactly
	// 3 decimal places without doing extra math.
	LatencyMin string `json:"latency_min,omitempty"`
	// LatencyAvg is a latency stat for the stats event.
	//
	// It's a string on purpose, as we'd like to have exactly
	// 3 decimal places without doing extra math.
	LatencyAvg string `json:"latency_avg,omitempty"`
	// LatencyMax is a latency stat for the stats event.
	//
	// It's a string on purpose, as we'd like to have exactly
	// 3 decimal places without doing extra math.
	LatencyMax string `json:"latency_max,omitempty"`

	// TotalDuration is a total amount of seconds that program was running.
	//
	// It's a string on purpose, as we'd like to have exactly
	// 3 decimal places without doing extra math.
	TotalDuration string `json:"total_duration,omitempty"`
	// StartTimestamp is used as a start time of TotalDuration for stats messages.
	StartTimestamp *time.Time `json:"start_timestamp,omitempty"`
	// EndTimestamp is used as an end of TotalDuration for stats messages.
	EndTimestamp *time.Time `json:"end_timestamp,omitempty"`

	LastSuccessfulProbe   *time.Time `json:"last_successful_probe,omitempty"`
	LastUnsuccessfulProbe *time.Time `json:"last_unsuccessful_probe,omitempty"`

	// LongestUptime in seconds.
	//
	// It's a string on purpose, as we'd like to have exactly
	// 3 decimal places without doing extra math.
	LongestUptime      string     `json:"longest_uptime,omitempty"`
	LongestUptimeEnd   *time.Time `json:"longest_uptime_end,omitempty"`
	LongestUptimeStart *time.Time `json:"longest_uptime_start,omitempty"`

	// LongestDowntime in seconds.
	//
	// It's a string on purpose, as we'd like to have exactly
	// 3 decimal places without doing extra math.
	LongestDowntime      string     `json:"longest_downtime,omitempty"`
	LongestDowntimeEnd   *time.Time `json:"longest_downtime_end,omitempty"`
	LongestDowntimeStart *time.Time `json:"longest_downtime_start,omitempty"`

	// TotalPacketLoss in seconds.
	//
	// It's a string on purpose, as we'd like to have exactly
	// 3 decimal places without doing extra math.
	TotalPacketLoss         string `json:"total_packet_loss,omitempty"`
	TotalPackets            uint   `json:"total_packets,omitempty"`
	TotalSuccessfulProbes   uint   `json:"total_successful_probes,omitempty"`
	TotalUnsuccessfulProbes uint   `json:"total_unsuccessful_probes,omitempty"`
	// TotalUptime in seconds.
	TotalUptime float64 `json:"total_uptime,omitempty"`
	// TotalDowntime in seconds.
	TotalDowntime float64 `json:"total_downtime,omitempty"`
}

// printStart prints the initial message before doing probes.
func (p *jsonPrinter) printStart(hostname string, port uint16) {
	p.print(JSONData{
		Type:     startEvent,
		Message:  T("TCPinging", map[string]interface{}{"Hostname": hostname, "Port": port}),
		Hostname: hostname,
		Port:     port,
	})
}

// printReply prints TCP probe replies according to our policies in JSON format.
func (p *jsonPrinter) printProbeSuccess(sourceAddr string, userInput userInput, streak uint, rtt float32) {
	var (
		// for *bool fields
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

func (p *jsonPrinter) printProbeFail(userInput userInput, streak uint) {
	var (
		// for *bool fields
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

// printStatistics prints all gathered stats when program exits.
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

// printTotalDownTime prints the total downtime,
// if the next retry was successful.
func (p *jsonPrinter) printTotalDownTime(downtime time.Duration) {
	p.print(JSONData{
		Type:          retrySuccessEvent,
		Message:       T("JsonNoResponse", map[string]interface{}{"Duration": durationToString(downtime)}),
		TotalDowntime: downtime.Seconds(),
	})
}

// printRetryingToResolve print the message retrying to resolve,
// after n failed probes.
func (p *jsonPrinter) printRetryingToResolve(hostname string) {
	p.print(JSONData{
		Type:     retryEvent,
		Message:  T("JsonRetrying", map[string]interface{}{"Hostname": hostname}),
		Hostname: hostname,
	})
}

func (p *jsonPrinter) printInfo(format string, args ...any) {
	p.print(JSONData{
		Type:    infoEvent,
		Message: fmt.Sprintf(format, args...),
	})
}

func (p *jsonPrinter) printError(format string, args ...any) {
	p.print(JSONData{
		Type:    errorEvent,
		Message: fmt.Sprintf(format, args...),
	})
}

func (p *jsonPrinter) printVersion() {
	p.print(JSONData{
		Type:    versionEvent,
		Message: T("Version", map[string]interface{}{"Version": version}),
	})
}

// MARK: SHARED HELPERS

// probeSuccessData creates template data for probe success messages.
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

// formatProbeSuccess returns a localized probe success message.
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

// formatProbeFail returns a localized probe failure message.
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

// durationToString creates a human-readable string for a given duration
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
	// Hours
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

	// Minutes
	case minutes >= 2:
		return Tp("DurMinutes", minutes, map[string]interface{}{"Count": minutes}) + " " +
			Tp("DurSeconds", intSeconds, map[string]interface{}{"Count": intSeconds})
	case minutes == 1 && intSeconds == 0:
		return Tp("DurMinutes", 1, map[string]interface{}{"Count": 1})
	case minutes == 1:
		return Tp("DurMinutes", 1, map[string]interface{}{"Count": 1}) + " " +
			Tp("DurSeconds", intSeconds, map[string]interface{}{"Count": intSeconds})

	// Seconds
	case seconds == 0 || seconds == 1 || (seconds >= 1 && seconds < 1.1):
		return Tp("DurSeconds", 1, map[string]interface{}{"Count": intSeconds})
	case seconds < 1:
		return T("DurSecondsFrac", map[string]interface{}{"Value": fmt.Sprintf("%.1f", seconds)})

	default:
		return Tp("DurSeconds", intSeconds, map[string]interface{}{"Count": intSeconds})
	}
}
