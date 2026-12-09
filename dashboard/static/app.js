const sliderThrottle = document.getElementById("slider-throttle");
const sliderBrake = document.getElementById("slider-brake");
const sliderTemp = document.getElementById("slider-temp");
const sliderVib = document.getElementById("slider-vib");

function vibPctToRms(pct) {
  const c = Math.max(0, Math.min(100, Number(pct) || 0));
  return (0.8 + c * 0.1).toFixed(1);
}

sliderThrottle.addEventListener("input", () => {
  document.getElementById("lbl-throttle").textContent = sliderThrottle.value + "%";
});
sliderBrake.addEventListener("input", () => {
  document.getElementById("lbl-brake").textContent = sliderBrake.value + "%";
});
sliderTemp.addEventListener("input", () => {
  document.getElementById("lbl-temp").textContent = sliderTemp.value + "°C";
});
if (sliderVib) {
  sliderVib.addEventListener("input", () => {
    document.getElementById("lbl-vib").textContent = `${sliderVib.value}% (${vibPctToRms(sliderVib.value)} mm/s RMS)`;
  });
}

function injectVibPct(val) {
  const pct = Math.max(0, Math.min(100, Number(val) || 0));
  if (sliderVib) {
    sliderVib.value = pct;
    document.getElementById("lbl-vib").textContent = `${pct}% (${vibPctToRms(pct)} mm/s RMS)`;
  }
  sendCmd("SENS:VIB_PCT=" + pct);
}

function resetVibSlider() {
  if (sliderVib) {
    sliderVib.value = 0;
    document.getElementById("lbl-vib").textContent = "0% (0.8 mm/s RMS)";
  }
}

function setThrottle(val) {
  sliderThrottle.value = val;
  document.getElementById("lbl-throttle").textContent = val + "%";
  sendCmd("THROTTLE=" + val);
}

function setBrake(val) {
  sliderBrake.value = val;
  document.getElementById("lbl-brake").textContent = val + "%";
  sendCmd("BRAKE=" + val);
}

let lastStreamTs = Date.now();
let prevThrottleCmd = null;

async function sendCmd(command, extraPayload = null) {
  const toast = document.getElementById("action-toast");
  try {
    const bodyObj = extraPayload ? { command, ...extraPayload } : { command };
    const res = await fetch("/api/command", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(bodyObj)
    });
    const data = await res.json();
    toast.textContent = (data.ok ? "[OK] " : "[REJECTED] ") + (data.message || command);
    toast.className = "mono " + (data.ok ? "ok-text" : "err-text");
  } catch (err) {
    toast.textContent = "Command error: " + err;
    toast.className = "mono err-text";
  }
}

function clearFaultsMaintainer(forcedRole = null) {
  const roleSel = document.getElementById("select-clear-role");
  const role = forcedRole || (roleSel ? roleSel.value : "MAINTAINER");
  sendCmd("CLEAR_FAULTS", { role });
}

function setDot(id, ok) {
  const el = document.getElementById(id);
  el.className = "dot " + (ok ? "dot-ok" : "dot-err");
}

function setBadge(id, text) {
  const el = document.getElementById(id);
  el.textContent = text;
  el.className = "zone-badge zone-" + text;
}

function renderState(s) {
  if (!s || !s.traction || !s.sensors) return;
  lastStreamTs = Date.now();

  document.getElementById("sim-clock").textContent = `t = ${s.timestamp_ms} ms`;

  const modePill = document.getElementById("pill-mode");
  if (s.renode_attached && s.renode_stale) {
    modePill.textContent = "MODE: RENODE STALE / TIMEOUT";
    modePill.className = "pill pill-err";
  } else if (s.renode_attached) {
    modePill.textContent = "MODE: RENODE 4-ECU STM32F4 HIL";
    modePill.className = "pill pill-ok";
  } else {
    modePill.textContent = "MODE: HOST CTCU + ECU LOGIC";
    modePill.className = "pill pill-info";
  }

  const mqttPill = document.getElementById("pill-mqtt");
  if (s.comms.mqtt_tls_connected) {
    mqttPill.textContent = "MQTT/TLS 1.3: CONNECTED";
    mqttPill.className = "pill pill-ok";
  } else {
    mqttPill.textContent = "MQTT/TLS: OFFLINE";
    mqttPill.className = "pill pill-err";
  }

  if (s.ecus) {
    setDot("dot-trac", s.ecus.traction);
    setDot("dot-brk", s.ecus.braking);
    setDot("dot-door", s.ecus.door);
    setDot("dot-diag", s.ecus.diagnostics);
  }

  /* Sensor 1: Speed */
  document.getElementById("kpi-speed").textContent = `${s.traction.speed_kmh} km/h`;
  document.getElementById("kpi-demand").textContent =
    `Demand: ${s.traction.throttle_cmd_pct}% | Torque: ${s.traction.applied_torque_pct}%` +
    (s.traction.inhibited ? " (INH)" : "");
  if (prevThrottleCmd !== 0 && s.traction.throttle_cmd_pct === 0) {
    sliderThrottle.value = 0;
    document.getElementById("lbl-throttle").textContent = "0%";
  }
  prevThrottleCmd = s.traction.throttle_cmd_pct;
  document.getElementById("bar-speed").style.width = `${Math.min(100, (s.traction.speed_kmh / 200) * 100)}%`;
  setBadge("kpi-speed-zone", s.traction.speed_zone || "NORMAL");

  /* Sensor 4: Motor Current */
  document.getElementById("kpi-current").textContent = `${s.sensors.motor_current_pct}% (${s.sensors.motor_current_a} A)`;
  document.getElementById("kpi-cur-rated").textContent = `Rated: ${s.sensors.rated_current_a} A`;
  document.getElementById("bar-current").style.width = `${Math.min(100, s.sensors.motor_current_pct)}%`;
  setBadge("kpi-cur-lvl", s.sensors.current_status);

  /* Sensor 3: Bearing Temp */
  document.getElementById("kpi-temp").textContent = s.sensors.temp_valid ? `${s.sensors.bearing_temp_c} °C` : "FAULT";
  document.getElementById("bar-temp").style.width = s.sensors.temp_valid ? `${Math.min(100, s.sensors.bearing_temp_c)}%` : "100%";
  setBadge("kpi-temp-lvl", s.sensors.temp_status);

  /* Sensor 2: Brake Pipe & Brake Cylinder Pressures */
  document.getElementById("kpi-bp-bc").textContent = `${s.braking.brake_pipe_bar.toFixed(1)} / ${s.braking.brake_cyl_bar.toFixed(1)} bar`;
  document.getElementById("kpi-brake-mode").textContent = `Mode: ${s.braking.mode} (${s.braking.pressure_pct}%)`;
  document.getElementById("bar-brake").style.width = `${s.braking.pressure_pct}%`;

  /* Sensor 5: Motor/Bearing Vibration (mm/s RMS, illustrative ISO 20816-3* thresholds) */
  document.getElementById("kpi-vib").textContent = s.sensors.vibration_valid
    ? `${s.sensors.vibration_mms.toFixed(1)} mm/s RMS`
    : "FAULT";
  const vibWarn = (s.sensors.vibration_warn_mms ?? 4.5).toFixed(1);
  const vibCrit = (s.sensors.vibration_crit_mms ?? 7.1).toFixed(1);
  document.getElementById("kpi-vib-base").textContent =
    `Base: ${s.sensors.vibration_baseline_mms.toFixed(1)} | Warn ≥${vibWarn} | Crit ≥${vibCrit}*`;
  document.getElementById("bar-vib").style.width = s.sensors.vibration_valid
    ? `${Math.min(100, (s.sensors.vibration_mms / 10.8) * 100)}%`
    : "100%";
  setBadge("kpi-vib-lvl", s.sensors.vibration_status);

  /* Sensor 6: Door Position Sensors */
  const doorEl = document.getElementById("kpi-door-lock");
  const doorSub = document.getElementById("kpi-door-sub");
  if (s.doors.interlock_breach || s.doors.cars.includes(3)) {
    doorEl.textContent = "SENSOR FAULT";
    doorEl.className = "kpi-val err-text";
    doorSub.textContent = "Interlock unsafe — traction inhibited";
  } else if (s.doors.all_closed_locked) {
    doorEl.textContent = "CLOSED + LOCKED";
    doorEl.className = "kpi-val ok-text";
    doorSub.textContent = "All 4 cars SAFE";
  } else if (s.doors.all_closed) {
    doorEl.textContent = "CLOSED (UNLOCKED)";
    doorEl.className = "kpi-val warn-text";
    doorSub.textContent = "WARNING — lock doors for traction";
  } else {
    doorEl.textContent = "OPEN";
    doorEl.className = "kpi-val warn-text";
    doorSub.textContent = "WARNING — doors open";
  }

  for (let i = 0; i < 4; i++) {
    const pos = s.doors.cars[i];
    const rect = document.getElementById(`door-${i}`);
    const lbl = document.getElementById(`door-${i}-lbl`);
    if (pos === 0) {
      rect.setAttribute("fill", "#10b981");
      lbl.textContent = "SAFE";
    } else if (pos === 1) {
      rect.setAttribute("fill", "#38bdf8");
      lbl.textContent = "UNLK";
    } else if (pos === 2) {
      rect.setAttribute("fill", "#f59e0b");
      lbl.textContent = "OPEN";
    } else {
      rect.setAttribute("fill", "#ef4444");
      lbl.textContent = "FAULT";
    }
  }

  /* Overall Safety & Interlock Indicators */
  const drvPill = document.getElementById("driver-interlock-pill");
  const allInterlocksSafe = !s.braking.eb_latched && !s.traction.inhibited &&
    s.doors.all_closed_locked && !s.doors.interlock_breach &&
    !s.traction.overspeed_fault && !s.sensors.sensor_fault &&
    s.sensors.temp_status !== "CRITICAL" && s.sensors.vibration_status !== "CRITICAL";
  if (s.braking.eb_latched) {
    drvPill.textContent = "EMERGENCY BRAKE ACTIVE";
    drvPill.className = "pill pill-err";
  } else if (!allInterlocksSafe) {
    drvPill.textContent = "TRACTION INHIBITED";
    drvPill.className = "pill pill-warn";
  } else {
    drvPill.textContent = "TRACTION PERMITTED";
    drvPill.className = "pill pill-ok";
  }

  const banner = document.getElementById("safety-banner");
  if (s.traction.overspeed_fault) {
    banner.textContent = s.traction.speed_kmh === 0
      ? "OVERSPEED FAULT LATCHED (>180 km/h) — Standstill: Clear Faults (Maintainer) required"
      : "OVERSPEED EMERGENCY (>180 km/h) — EMERGENCY BRAKE ACTIVE";
    banner.className = "banner-crit";
  } else if (s.braking.watchdog_fault) {
    banner.textContent = "ECU WATCHDOG FAULT LATCHED — EMERGENCY BRAKE ACTIVE (Clear Faults required)";
    banner.className = "banner-crit";
  } else if (s.braking.eb_latched) {
    banner.textContent = s.traction.speed_kmh === 0
      ? "EMERGENCY BRAKE APPLIED — VERIFY SAFETY CHECKS & RELEASE EB"
      : "EMERGENCY BRAKE ACTIVE — DECELERATING TO STANDSTILL";
    banner.className = "banner-crit";
  } else if (s.sensors.sensor_fault || s.sensors.temp_status === "CRITICAL" ||
             s.sensors.current_status === "CRITICAL" || s.sensors.vibration_status === "CRITICAL") {
    banner.textContent = "CRITICAL PROTECTION / INTERLOCK ACTIVE";
    banner.className = "banner-crit";
  } else if (s.traction.overspeed_warning || s.sensors.temp_status === "WARNING" ||
             s.sensors.current_status === "WARNING" || s.sensors.vibration_status === "WARNING" ||
             !s.doors.all_closed_locked) {
    banner.textContent = "WARNING ACTIVE";
    banner.className = "banner-warn";
  } else {
    banner.textContent = "ALL SYSTEMS NOMINAL";
    banner.className = "banner-ok";
  }

  const maintPanel = document.getElementById("maintainer-recovery-panel");
  const maintChecks = document.getElementById("maint-checks");
  const btnClear3 = document.getElementById("btn-clear-faults-sec3");
  const btnRel3 = document.getElementById("btn-release-eb-sec3");
  if (maintPanel && maintChecks) {
    const standstillOk = s.traction.speed_kmh === 0;
    const sensorsOk = !s.sensors.sensor_fault &&
      s.sensors.temp_valid && s.sensors.vibration_valid &&
      s.sensors.temp_status !== "CRITICAL" &&
      s.sensors.vibration_status !== "CRITICAL" &&
      s.sensors.motor_current_pct <= 100;
    const doorsLockedOk = s.doors.all_closed_locked && !s.doors.interlock_breach;
    const faults = [];
    if (s.traction.overspeed_fault) faults.push("OVERSPEED");
    if (s.sensors.current_status === "CRITICAL" && s.traction.inhibited) faults.push("OVERLOAD");
    if (s.doors.interlock_breach || s.doors.cars.includes(3)) faults.push("DOOR_BREACH");
    if (s.braking.watchdog_fault) faults.push("WATCHDOG");
    if (s.sensors.sensor_fault) faults.push("SENSOR_FAULT");
    const faultText = faults.length ? faults.join("+") : "NONE";

    maintChecks.textContent =
      `Standstill: ${standstillOk ? "OK (0 km/h)" : s.traction.speed_kmh + " km/h"} | ` +
      `Sensors: ${sensorsOk ? "HEALTHY" : "UNSAFE"} | ` +
      `Doors: ${doorsLockedOk ? "LOCKED" : "UNSAFE"} | ` +
      `Latched Faults: ${faultText}`;
    const needMaintClear = faults.length > 0;
    const readyForEbRelease = s.braking.eb_latched && !needMaintClear && standstillOk && sensorsOk && doorsLockedOk;
    maintPanel.className = "maint-box" + ((needMaintClear || s.braking.eb_latched) ? " maint-box-alert" : "");
    if (btnClear3) {
      btnClear3.className = "btn " + (needMaintClear ? "btn-warn" : "btn-secondary");
    }
    if (btnRel3) {
      btnRel3.className = "btn " + (readyForEbRelease ? "btn-ok" : "btn-secondary");
    }
  }

  document.getElementById("val-can-rx").textContent = s.comms.can_rx_total;
  document.getElementById("val-canfd-tx").textContent = s.comms.canfd_tx_total;
  document.getElementById("val-eth").textContent = s.comms.eth_link_up ? "UP (100M FD)" : "LINK DOWN";
  if (s.broker) {
    document.getElementById("val-broker").textContent = `:${s.broker.mqtt_port} (${s.broker.total_publishes} msgs)`;
  }
  document.getElementById("val-tls").textContent = s.comms.tls_cipher || "--";

  document.getElementById("val-secboot").textContent = s.security.secure_boot;
  document.getElementById("val-ota").textContent = `v${s.security.ota_active_version} / ${s.security.ota_last_status}`;
  document.getElementById("val-mac-err").textContent = s.security.mac_failures;
  document.getElementById("val-replay-err").textContent = s.security.replay_rejections;
  document.getElementById("val-door-rej").textContent = s.doors.rejected_open_count;
  document.getElementById("val-sec-alerts").textContent = s.security.security_alerts;

  const logBox = document.getElementById("event-log");
  logBox.innerHTML = s.events
    .slice()
    .reverse()
    .map(ev => `<div class="log-line sev-${ev.sev}">[${ev.ts} ms] [${ev.sev}] [${ev.cat}] ${ev.msg}</div>`)
    .join("");
}

const evtSource = new EventSource("/api/stream");
evtSource.onmessage = (e) => {
  try {
    renderState(JSON.parse(e.data));
  } catch (_) {}
};
evtSource.onerror = () => {
  const modePill = document.getElementById("pill-mode");
  modePill.textContent = "STREAM DISCONNECTED";
  modePill.className = "pill pill-err";
};

setInterval(() => {
  if (Date.now() - lastStreamTs > 3000) {
    const modePill = document.getElementById("pill-mode");
    modePill.textContent = "TELEMETRY STALE (>3s)";
    modePill.className = "pill pill-err";
  }
}, 1000);

fetch("/api/state").then(r => r.json()).then(renderState).catch(() => {});
