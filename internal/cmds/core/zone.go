package core

import (
	"encoding/binary"
	"strings"
	"time"
)

// zoneRules are the zones people set TZ to, with the rules they keep to now, as TZ itself can give them. The real
// database is on the host, where an attacker's text must not go.
const zoneRules = `UTC0 UTC Etc/UTC UCT Etc/UCT Zulu Etc/Zulu Universal
GMT0 GMT Etc/GMT Greenwich GMT0 Africa/Abidjan Africa/Accra Atlantic/Reykjavik Iceland
WAT-1 Africa/Lagos
CAT-2 Africa/Harare Africa/Khartoum
SAST-2 Africa/Johannesburg
EAT-3 Africa/Nairobi
EET-2EEST,M4.5.5/0,M10.5.4/24 Africa/Cairo Egypt
<+01>-1 Africa/Casablanca
CET-1 Africa/Algiers Africa/Tunis
EST5EDT,M3.2.0,M11.1.0 America/New_York US/Eastern America/Toronto America/Detroit EST5EDT
CST6CDT,M3.2.0,M11.1.0 America/Chicago US/Central America/Winnipeg CST6CDT
MST7MDT,M3.2.0,M11.1.0 America/Denver US/Mountain America/Edmonton MST7MDT
PST8PDT,M3.2.0,M11.1.0 America/Los_Angeles US/Pacific America/Vancouver PST8PDT
AST4ADT,M3.2.0,M11.1.0 America/Halifax
NST3:30NDT,M3.2.0,M11.1.0 America/St_Johns
AKST9AKDT,M3.2.0,M11.1.0 America/Anchorage US/Alaska
MST7 America/Phoenix US/Arizona MST
HST10 Pacific/Honolulu US/Hawaii HST
EST5 America/Panama America/Jamaica EST
CST6 America/Mexico_City America/Costa_Rica
<-03>3 America/Sao_Paulo Brazil/East America/Argentina/Buenos_Aires America/Buenos_Aires America/Montevideo
<-05>5 America/Bogota America/Lima
<-04>4 America/Caracas America/La_Paz America/Manaus
<-04>4<-03>,M9.1.6/24,M4.1.6/24 America/Santiago
CST5CDT,M3.2.0/0,M11.1.0/1 America/Havana Cuba
GMT0BST,M3.5.0/1,M10.5.0 Europe/London GB
IST-1GMT0,M10.5.0,M3.5.0/1 Europe/Dublin
WET0WEST,M3.5.0/1,M10.5.0 Europe/Lisbon Portugal WET
CET-1CEST,M3.5.0,M10.5.0/3 Europe/Berlin Europe/Paris Europe/Amsterdam Europe/Madrid Europe/Rome Europe/Brussels Europe/Vienna Europe/Zurich Europe/Stockholm Europe/Oslo Europe/Copenhagen Europe/Prague Europe/Budapest Europe/Warsaw Poland Europe/Belgrade Europe/Zagreb Europe/Luxembourg CET MET
EET-2EEST,M3.5.0/3,M10.5.0/4 Europe/Helsinki Europe/Kiev Europe/Kyiv Europe/Athens Europe/Bucharest Europe/Sofia Europe/Vilnius Europe/Riga Europe/Tallinn EET
EET-2EEST,M3.5.0,M10.5.0/3 Europe/Chisinau
MSK-3 Europe/Moscow W-SU Europe/Simferopol
<+03>-3 Europe/Istanbul Turkey Europe/Minsk Asia/Istanbul Asia/Riyadh Asia/Baghdad Asia/Kuwait Asia/Qatar
<+04>-4 Asia/Dubai Asia/Baku Asia/Tbilisi Asia/Yerevan Europe/Samara
<+0330>-3:30 Asia/Tehran Iran
<+0430>-4:30 Asia/Kabul
IST-2IDT,M3.4.4/26,M10.5.0 Asia/Jerusalem Asia/Tel_Aviv Israel
EET-2EEST,M3.5.0/0,M10.5.0/0 Asia/Beirut
PKT-5 Asia/Karachi
<+05>-5 Asia/Tashkent Asia/Yekaterinburg Asia/Almaty Asia/Samarkand
IST-5:30 Asia/Kolkata Asia/Calcutta
<+0530>-5:30 Asia/Colombo
<+0545>-5:45 Asia/Kathmandu
<+06>-6 Asia/Dhaka Asia/Omsk Asia/Bishkek
<+0630>-6:30 Asia/Yangon
<+07>-7 Asia/Bangkok Asia/Ho_Chi_Minh Asia/Saigon Asia/Novosibirsk Asia/Krasnoyarsk Asia/Phnom_Penh
WIB-7 Asia/Jakarta
CST-8 Asia/Shanghai PRC Asia/Chongqing Asia/Taipei Asia/Macau ROC
HKT-8 Asia/Hong_Kong Hongkong
<+08>-8 Asia/Singapore Singapore Asia/Kuala_Lumpur Asia/Irkutsk
PST-8 Asia/Manila
AWST-8 Australia/Perth
JST-9 Asia/Tokyo Japan
KST-9 Asia/Seoul Asia/Pyongyang ROK
<+09>-9 Asia/Yakutsk
ACST-9:30ACDT,M10.1.0,M4.1.0/3 Australia/Adelaide
ACST-9:30 Australia/Darwin
AEST-10 Australia/Brisbane
AEST-10AEDT,M10.1.0,M4.1.0/3 Australia/Sydney Australia/Melbourne Australia/Hobart Australia/Canberra
<+10>-10 Asia/Vladivostok
NZST-12NZDT,M9.5.0,M4.1.0/3 Pacific/Auckland NZ`

var zones = func() map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(zoneRules, "\n") {
		w := strings.Fields(l)
		for _, n := range w[1:] {
			m[n] = w[0]
		}
	}
	return m
}()

// zone is the time zone a TZ stands for: a name, or rules such as JST-9 and EST5EDT,M3.2.0,M11.1.0.
func zone(tz string) *time.Location {
	tz = strings.TrimPrefix(tz, ":")
	if tz == "" || tz == "UTC" {
		return time.UTC
	}
	if r, ok := zones[tz]; ok {
		return rules(r)
	}
	name, rest := "", tz
	if s, ok := strings.CutPrefix(tz, "<"); ok {
		if a, b, ok := strings.Cut(s, ">"); ok && len(a) >= 3 && len(tz) < 64 {
			name, rest = a, b
		}
	} else {
		i := 0
		for i < len(tz) && i < 64 && (tz[i]|0x20 >= 'a' && tz[i]|0x20 <= 'z') {
			i++
		}
		if i >= 3 {
			name, rest = tz[:i], tz[i:]
		}
	}
	if name == "" || rest == "" || strings.IndexByte("+-0123456789", rest[0]) < 0 || len(tz) > 128 {
		return time.FixedZone(name, 0)
	}
	// As much of it as makes sense counts.
	for end := len(tz); end > len(tz)-len(rest); end-- {
		if l := rules(tz[:end]); l != nil {
			return l
		}
	}
	return time.FixedZone(name, 0)
}

// rules makes a zone of a POSIX TZ string. The one way to have the time package read those is as the end of a zone
// file, so it gets a file with nothing else in it. nil means the string is no good.
func rules(tz string) *time.Location {
	head := func(types, chars uint32) []byte {
		b := append([]byte("TZif2"), make([]byte, 15)...)
		for _, n := range []uint32{0, 0, 0, 0, types, chars} {
			b = binary.BigEndian.AppendUint32(b, n)
		}
		return b
	}
	const bad = "?"
	info := []byte{0, 0, 0, 0, 0, 0, bad[0], 0} // one type, named bad: what is left when the rules cannot be read
	b := append(head(1, 2), info...)
	b = append(append(b, head(1, 2)...), info...)
	b = append(append(b, '\n'), tz+"\n"...)
	l, err := time.LoadLocationFromTZData("Local", b)
	if err != nil {
		return nil
	}
	if n, _ := time.Unix(0, 0).In(l).Zone(); n == bad {
		return nil
	}
	return l
}
