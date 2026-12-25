package java

import (
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func TestCommands(t *testing.T) {
	for src, want := range map[string]string{
		`println "id".execute().text`:                               "id",
		`def c = ["sh","-c","id; uname"]; println c.execute().text`: "sh -c 'id; uname'",
		`#{new String(T(org.springframework.util.StreamUtils).copyToByteArray(T(java.lang.Runtime).getRuntime().exec(new String[]{"cat","/etc/passwd"}).getInputStream()))}`: "cat /etc/passwd",
		`T(java.lang.Runtime).getRuntime().exec("touch /tmp/a")`:                                                  "touch /tmp/a",
		`#set($x='') #set($rt=$x.class.forName('java.lang.Runtime')) #set($ex=$rt.getRuntime().exec('id'))`:       "id",
		`exec(java.lang.Runtime.getRuntime(),'touch /tmp/success')`:                                               "touch /tmp/success",
		`String cmd = "who"; String[] a = {"/bin/sh","-c",cmd+"ami"}; Process p = new ProcessBuilder(a).start();`: "/bin/sh -c whoami",
		`com.tangosol.coherence.mvel2.sh.ShellSession("java.lang.Runtime.getRuntime().exec('curl x');")`:          "curl x",
		`Runtime.getRuntime().exec(new String(Base64.getDecoder().decode("aWQ=")))`:                               "id",
		"def p = '''id'''.execute()": "id",
		`(#c='id; pwd').(#cs=(#win?{'cmd.exe','/c',#c}:{'/bin/bash','-c',#c})).(#p=new java.lang.ProcessBuilder(#cs))`: "/bin/bash -c 'id; pwd'",
		`System.out.println("exec")`: "",
	} {
		if got := strings.Join(Commands(src), "|"); got != want {
			t.Errorf("%s\n got %q\nwant %q", src, got, want)
		}
	}
}

func TestPage(t *testing.T) {
	const shell = `<%@ page import="java.util.*,java.io.*"%><% if("j".equals(request.getParameter("pwd"))){ java.io.InputStream in = Runtime.getRuntime().exec(request.getParameter("cmd")).getInputStream(); int a = -1; byte[] b = new byte[2048]; while((a=in.read(b))!=-1){ out.println(new String(b)); } } %>//`
	const form = `<HTML><BODY><FORM METHOD="GET" NAME="f" ACTION=""><INPUT TYPE="text" NAME="cmd"></FORM><pre>
<% if (request.getParameter("cmd") != null) { out.println("Command: " + request.getParameter("cmd") + "<BR>"); Process p; p = Runtime.getRuntime().exec(request.getParameter("cmd")); OutputStream os = p.getOutputStream(); InputStream in = p.getInputStream(); } %></pre>`
	for _, c := range []struct{ src, query, want, ran string }{
		{shell, "pwd=j&cmd=id", "<id>//", "id"},
		{shell, "pwd=x&cmd=id", "//", ""},
		{form, "cmd=id", "<HTML><BODY><FORM METHOD=\"GET\" NAME=\"f\" ACTION=\"\"><INPUT TYPE=\"text\" NAME=\"cmd\"></FORM><pre>\nCommand: id<BR><id></pre>", "id"},
		{form, "", "<HTML><BODY><FORM METHOD=\"GET\" NAME=\"f\" ACTION=\"\"><INPUT TYPE=\"text\" NAME=\"cmd\"></FORM><pre>\n</pre>", ""},
		{`<%=1234*5678%>`, "", "7006652", ""},
		{`<% out.print(7*6); out.println(100000*100000); %>`, "", "421410065408", ""},
		{`<% out.println("e165421110ba03099a1c0393373c5b43"); %>`, "", "e165421110ba03099a1c0393373c5b43", ""},
	} {
		q := map[string]string{}
		for _, p := range strings.Split(c.query, "&") {
			if k, v, ok := strings.Cut(p, "="); ok {
				q[k] = v
			}
		}
		var ran []string
		got := Page(c.src, func(_, n string) (string, bool) { v, ok := q[n]; return v, ok }, func(l string) string { ran = append(ran, l); return "<" + l + ">" })
		if got != c.want || strings.Join(ran, "|") != c.ran {
			t.Errorf("%s?%s\n got %q, ran %q\nwant %q, %q", c.src, c.query, got, ran, c.want, c.ran)
		}
	}
	if got := XML(`<void class="java.lang.ProcessBuilder"><array class="java.lang.String" length="3"><void index="0"><string>/bin/bash</string></void><void index="1"><string>-c</string></void><void index="2"><string>id &gt; /tmp/a</string></void></array>`); got != "/bin/bash -c 'id > /tmp/a'" {
		t.Errorf("XML: %q", got)
	}
}

func FuzzJava(f *testing.F) {
	f.Add(`String a = "b"; exec(new String[]{"a",a+'c'})`)
	f.Add(`<%@ x %><% if("a".equals(request.getParameter("b"))){out.print("x"+"y");} %><%=2*3%>`)
	f.Add(`<string>a</string>ProcessBuilder<string><![CDATA[b]]></string>`)
	f.Fuzz(func(t *testing.T, s string) {
		at := time.Now()
		Commands(s)
		XML(s)
		Page(s, func(_, n string) (string, bool) { return n, n != "" }, func(l string) string { return l })
		if d := time.Since(at); d > raced.Limit(2*time.Second) {
			t.Errorf("%v", d)
		}
	})
}

// A page may ask for one long parameter many times, and a command may be made of one long value many times.
func TestWhatIsAskedOftenIsNotHeldOften(t *testing.T) {
	long := strings.Repeat("a", 1<<20)
	page := strings.Repeat(`<%= request.getParameter("x") %>`, 2000)
	if n := len(Page(page, func(string, string) (string, bool) { return long, true }, func(string) string { return "" })); n > 8<<20 {
		t.Errorf("%d bytes for a parameter", n)
	}
	if n := len(Page(strings.Repeat(`<% out.print(1);Runtime.getRuntime().exec("id"); %>`, 1000), func(string, string) (string, bool) { return "", false }, func(string) string { return long })); n > 8<<20 {
		t.Errorf("%d bytes of output", n)
	}
	src := `String a = "` + long[:30000] + `"; Runtime.getRuntime().exec(` + strings.Repeat("a+", 63) + `a);`
	for _, l := range Commands(src) {
		if len(l) > 256<<10 {
			t.Errorf("a command of %d bytes", len(l))
		}
	}
}
