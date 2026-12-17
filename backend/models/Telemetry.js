const mongoose = require('mongoose');

const TelemetrySchema = new mongoose.Schema({
  cpuUsage: {
    type: Number,
    required: true,
  },
  ramUsage: {
    type: Number,
    required: true,
  },
  packetsPerSec: {
    type: Number,
    default: 0,
  },
  activeConnections: {
    type: Number,
    default: 0,
  },
  timestamp: {
    type: Date,
    default: Date.now,
    index: true,
  },
});

module.exports = mongoose.model('Telemetry', TelemetrySchema);

