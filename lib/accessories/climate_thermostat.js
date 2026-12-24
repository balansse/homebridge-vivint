const Thermostat = require('./thermostat.js')
const settle = require('../settle.js')
const { describeError } = require('../http.js')
const { CLIMATE_DEVICE_TYPE, fanModeName } = require('../climate_data.js')

// A Nest thermostat linked to Vivint (#176). It is not in the panel's device list: ClimateManager (climate.js) keeps
// `data` current from Vivint's climate service and `vivintApi` is only used for commands.
//
// The service accepts about five changes a minute for each command, so the temperature changes of a slider drag (or of
// a scene, which sets the mode and one or two temperatures at once) are collected and sent as one request.
const SETTLE_MS = 800
// Together with the gRPC timeout (7 s) this stays below the 9 s after which HomeKit gives up on a write
const SETTLE_MAX_MS = 1800

const MIN_SET_POINT_C = 10
const MAX_SET_POINT_C = 32

class ClimateThermostat extends Thermostat {
	constructor(accessory, data, config, log, homebridge, vivintApi) {
		super(accessory, data, config, log, homebridge, vivintApi)
		this.stale = false
		this.modeWrite = Promise.resolve()
		this.writeTemperatures = settle((changes) => this.sendTemperatures(changes), SETTLE_MS, SETTLE_MAX_MS)
		this.limitTargetModes()
	}

	/** Set by ClimateManager: applies a change Vivint accepted, before the service's stream reports it. */
	onAccepted() {}

	/** Whether the values can be trusted. HomeKit shows "No Response" otherwise. */
	get available() {
		return !this.stale && this.data.Online !== false && typeof this.data.Value === 'number'
	}

	setStale(stale) {
		this.stale = stale
	}

	/** Offers only the modes the thermostat has, e.g. no Cool on a heat-only system. */
	limitTargetModes() {
		const supported = this.data.ModesSupported || []
		const { OFF, HEAT, COOL, AUTO } = this.Characteristic.TargetHeatingCoolingState
		const valid = [[OFF, 'OFF'], [HEAT, 'HEAT'], [COOL, 'COOL'], [AUTO, 'AUTO']]
			.filter(([, name]) => supported.includes(name))
			.map(([value]) => value)
		this.targetModes = valid.length > 0 ? valid : [OFF, HEAT, COOL, AUTO]
		const mode = this.service.getCharacteristic(this.Characteristic.TargetHeatingCoolingState)
		// A value outside the new list would make HAP warn, so it is corrected first
		if (typeof mode.updateValue === 'function') mode.updateValue(this.getOperatingMode())
		mode.setProps({ validValues: this.targetModes })
	}

	getOperatingMode() {
		const mode = super.getOperatingMode()
		if (!this.targetModes || this.targetModes.includes(mode)) return mode
		// Eco counts as Auto, which a heat-only or cool-only system doesn't have
		const { OFF, HEAT, COOL, AUTO } = this.Characteristic.TargetHeatingCoolingState
		if (mode !== AUTO) return this.targetModes[0]
		return [HEAT, COOL, OFF].find((m) => this.targetModes.includes(m))
	}

	// Vivint leaves out a set point the current mode doesn't use. HomeKit always reads both, within the allowed range.
	setPointOr(value) {
		const temperature = typeof value === 'number' ? this.unroundTemperature(value) : super.getTemperatureValue()
		return Math.min(MAX_SET_POINT_C, Math.max(MIN_SET_POINT_C, temperature))
	}

	getHeatSetPoint() {
		return this.setPointOr(this.data.HeatSetPoint)
	}

	getCoolSetPoint() {
		return this.setPointOr(this.data.CoolSetPoint)
	}

	getTargetTemperatureValue() {
		return this.setPointOr(super.getTargetTemperatureValue())
	}

	getCoolingThresholdTemperatureValue() {
		return this.setPointOr(super.getCoolingThresholdTemperatureValue())
	}

	getHeatingThresholdTemperatureValue() {
		return this.setPointOr(super.getHeatingThresholdTemperatureValue())
	}

	async setTargetHeatingCoolingState(state, callback) {
		const { HEAT, COOL, AUTO } = this.Characteristic.TargetHeatingCoolingState
		const mode = { [HEAT]: 'HEAT', [COOL]: 'COOL', [AUTO]: 'AUTO' }[state] || 'OFF'
		// Temperatures from the same scene wait for this: they may only be valid in the new mode
		const write = this.command('SetOperatingMode', 'operating_mode_setting', { mode }, { current_mode: mode })
		this.modeWrite = write.catch(() => {})
		return this.answer(write, `mode to ${mode}`, callback)
	}

	async setTargetTemperature(value, callback) {
		return this.answer(this.writeTemperatures({ target: value }), 'target temperature', callback)
	}

	async setHeatingThresholdTemperature(value, callback) {
		return this.answer(this.writeTemperatures({ heat: value }), 'heating temperature', callback)
	}

	async setCoolingThresholdTemperature(value, callback) {
		return this.answer(this.writeTemperatures({ cool: value }), 'cooling temperature', callback)
	}

	async setFanOn(on, callback) {
		const mode = on ? fanModeName(Thermostat.fanOnMode(this.config), this.data.FanModesSupported) : 'AUTO_LOW'
		return this.answer(
			this.command('SetFanMode', 'fan_setting', { mode }, { current_mode: mode, is_on: Boolean(on) }),
			'fan', callback)
	}

	/** Sends the collected temperature changes in the form the current mode needs. */
	async sendTemperatures({ target, heat, cool }) {
		await this.modeWrite
		const { HEAT, COOL, AUTO } = this.Characteristic.TargetHeatingCoolingState
		switch (this.getOperatingMode()) {
			case HEAT: {
				const celsius = target !== undefined ? target : heat
				if (celsius === undefined) return
				return this.command('SetHeatSetpoint', 'setpoints', { celsius }, { heat_setpoint: celsius })
			}
			case COOL: {
				const celsius = target !== undefined ? target : cool
				if (celsius === undefined) return
				return this.command('SetCoolSetpoint', 'setpoints', { celsius }, { cool_setpoint: celsius })
			}
			case AUTO: {
				// The target temperature has no meaning here; both limits go together so that Nest can check their gap
				if (heat === undefined && cool === undefined) return
				const low = heat !== undefined ? heat : this.data.HeatSetPoint
				const high = cool !== undefined ? cool : this.data.CoolSetPoint
				if (high === undefined) return this.command('SetHeatSetpoint', 'setpoints', { celsius: low }, { heat_setpoint: low })
				if (low === undefined) return this.command('SetCoolSetpoint', 'setpoints', { celsius: high }, { cool_setpoint: high })
				return this.command('SetTemperatureSetpoints', 'setpoints',
					{ heat_celsius: low, cool_celsius: high }, { heat_setpoint: low, cool_setpoint: high })
			}
		}
	}

	async command(method, component, fields, accepted) {
		const componentId = (this.data.ComponentIds || {})[component]
		if (!componentId) throw new Error('this thermostat does not support it')
		await this.vivintApi.climateRequest(method, this.id, componentId, fields)
		this.onAccepted(component, accepted)
	}

	async answer(write, label, callback) {
		try {
			await write
			callback(null)
		} catch (err) {
			const reason = err && err.code === 'RESOURCE_EXHAUSTED'
				? 'too many changes, Vivint allows about 5 a minute. Try again in a minute.'
				: describeError(err)
			this.log.error(`[${this.name}] Failure setting the ${label}:`, reason)
			callback(new Error(`Failure setting the ${label}: ${reason}`))
		}
	}

	handleSnapshot(data) {
		const modes = `${this.data.ModesSupported}`
		super.handleSnapshot(data)
		if (`${this.data.ModesSupported}` !== modes) this.limitTargetModes()
	}

	notify() {
		if (this.available) super.notify()
	}

	static appliesTo(data) {
		return data.Type === CLIMATE_DEVICE_TYPE
	}

	static addServices(accessory, Service, config, data) {
		super.addServices(accessory, Service, config, data)
		if (!ClimateThermostat.hasFan(data)) accessory.removeService(accessory.getService(Service.Fan))
	}

	static hasFan(data) {
		return Boolean(data.ComponentIds && data.ComponentIds.fan_setting)
	}
}

// Reads fail while the values can't be trusted
for (const getter of ['getCurrentHeatingCoolingState', 'getTargetHeatingCoolingState', 'getCurrentTemperature',
	'getTargetTemperature', 'getCurrentRelativeHumidity', 'getCoolingThresholdTemperature', 'getHeatingThresholdTemperature',
	'getFanOn']) {
	ClimateThermostat.prototype[getter] = function (callback) {
		if (!this.available) return callback(new Error('The thermostat is offline'))
		return Thermostat.prototype[getter].call(this, callback)
	}
}

module.exports = ClimateThermostat
