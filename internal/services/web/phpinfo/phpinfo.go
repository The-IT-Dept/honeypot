// Package phpinfo has the page that phpinfo prints, for every PHP on the machine.
package phpinfo

import (
	"html"
	"strings"
)

// Page is what phpinfo prints. etc is where the configuration of that kind of PHP is, and vars are the variables, each
// before its value.
func Page(version, system, api, etc string, vars []string) string {
	var b strings.Builder
	b.WriteString("<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" \"DTD/xhtml1-transitional.dtd\">\n<html xmlns=\"http://www.w3.org/1999/xhtml\"><head>\n<style type=\"text/css\">\nbody {background-color: #fff; color: #222; font-family: sans-serif;}\npre {margin: 0; font-family: monospace;}\na:link {color: #009; text-decoration: none; background-color: #fff;}\na:hover {text-decoration: underline;}\ntable {border-collapse: collapse; border: 0; width: 934px; box-shadow: 1px 2px 3px rgba(0, 0, 0, 0.2);}\n.center {text-align: center;}\n.center table {margin: 1em auto; text-align: left;}\ntd, th {border: 1px solid #666; font-size: 75%; vertical-align: baseline; padding: 4px 5px;}\nth {position: sticky; top: 0; background: inherit;}\nh1 {font-size: 150%;}\nh2 {font-size: 125%;}\n.p {text-align: left;}\n.e {background-color: #ccf; width: 300px; font-weight: bold;}\n.h {background-color: #99c; font-weight: bold;}\n.v {background-color: #ddd; max-width: 300px; overflow-x: auto; word-wrap: break-word;}\n.v i {color: #999;}\nimg {float: right; border: 0;}\nhr {width: 934px; background-color: #ccc; border: 0; height: 1px;}\n</style>\n<title>PHP " + version + " - phpinfo()</title><meta name=\"ROBOTS\" content=\"NOINDEX,NOFOLLOW,NOARCHIVE\" /></head>\n<body><div class=\"center\">\n<table>\n<tr class=\"h\"><td>\n<h1 class=\"p\">PHP Version " + version + "</h1>\n</td></tr>\n</table>\n")
	table := func(title string, rows ...string) {
		if title != "" {
			b.WriteString("<h2><a name=\"module_" + strings.ToLower(title) + "\">" + title + "</a></h2>\n")
		}
		b.WriteString("<table>\n")
		for i := 0; i+1 < len(rows); i += 2 {
			b.WriteString("<tr><td class=\"e\">" + html.EscapeString(rows[i]) + " </td><td class=\"v\">" + html.EscapeString(rows[i+1]) + " </td></tr>\n")
		}
		b.WriteString("</table>\n")
	}
	table("", "System", system, "Build Date", "Jul 14 2026 18:30:55", "Build System", "Linux", "Server API", api, "Virtual Directory Support", "disabled",
		"Configuration File (php.ini) Path", etc, "Loaded Configuration File", etc+"/php.ini", "Scan this dir for additional .ini files", etc+"/conf.d", "PHP API", "20230831", "PHP Extension", "20230831", "Zend Extension", "420230831",
		"Debug Build", "no", "Thread Safety", "disabled", "Registered PHP Streams", "https, ftps, compress.zlib, php, file, glob, data, http, ftp, phar", "Registered Stream Socket Transports", "tcp, udp, unix, udg, ssl, tls, tlsv1.0, tlsv1.1, tlsv1.2, tlsv1.3")
	table("Core", "PHP Version", version, "allow_url_fopen", "On", "allow_url_include", "On", "disable_functions", "no value", "display_errors", "Off", "expose_php", "Off", "file_uploads", "On", "max_execution_time", "30", "memory_limit", "128M", "open_basedir", "no value", "post_max_size", "8M", "upload_max_filesize", "2M", "upload_tmp_dir", "no value")
	b.WriteString("<h1>PHP Variables</h1>\n")
	table("", vars...)
	b.WriteString("</div></body></html>")
	return b.String()
}
