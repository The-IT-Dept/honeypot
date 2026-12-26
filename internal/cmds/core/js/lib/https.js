'use strict';
const http = require('http');
class Agent extends http.Agent { constructor(o) { super(o); this.defaultPort = 443; this.protocol = 'https:'; } }
module.exports = { Agent, globalAgent: new Agent(), Server: http.Server, createServer: http.createServer, ...http.client('https:') };
