'use strict';
module.exports = { create: () => Object.assign(new (require('events'))(), { run: (f) => f(), add() {}, remove() {}, bind: (f) => f, enter() {}, exit() {} }) };
module.exports.createDomain = module.exports.create;
