package services

import (
	_ "github.com/the-it-dept/honeypot/internal/services/msrpc" // the Windows machine
	_ "github.com/the-it-dept/honeypot/internal/services/mssql"
	_ "github.com/the-it-dept/honeypot/internal/services/rdp"
	_ "github.com/the-it-dept/honeypot/internal/services/smb"
	_ "github.com/the-it-dept/honeypot/internal/services/vnc"
	_ "github.com/the-it-dept/honeypot/internal/services/winrm"
)
