'use strict';
class PerformanceObserver { observe() {} disconnect() {} }
module.exports = { performance, PerformanceObserver, constants: {}, monitorEventLoopDelay: () => ({ enable() {}, disable() {}, min: 0, max: 0, mean: 0, percentile: () => 0 }), createHistogram: () => ({ record() {} }) };
