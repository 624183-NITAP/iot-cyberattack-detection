
"use client";

import { useEffect, useState } from "react";

type SecurityEvent = {
  id: number;
  time: string;
  type: string;
  device: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  method: string;
};

const initialEvents: SecurityEvent[] = [
  {
    id: 1,
    time: "09:41:12",
    type: "ML Intrusion Detected",
    device: "PICO-W-001",
    severity: "Critical",
    method: "UNSW-NB15 ML",
  },
  {
    id: 2,
    time: "09:40:48",
    type: "Unauthorized Device",
    device: "UNKNOWN-07",
    severity: "High",
    method: "AuthGuard",
  },
  {
    id: 3,
    time: "09:39:31",
    type: "Sensor Anomaly",
    device: "PICO-W-002",
    severity: "Medium",
    method: "AnomalyDetector",
  },
  {
    id: 4,
    time: "09:37:04",
    type: "Flood Attack",
    device: "ATTACKER-01",
    severity: "High",
    method: "FloodDetector",
  },
];

export default function Home() {
  const [events, setEvents] = useState<SecurityEvent[]>(initialEvents);
  const [systemOnline, setSystemOnline] = useState(true);
  const [mlAvailable, setMlAvailable] = useState(true);
  const [devices, setDevices] = useState(7);
  const [alerts, setAlerts] = useState(12);
  const [temperature, setTemperature] = useState(27.4);
  const [humidity, setHumidity] = useState(61);

  // Simulated live sensor/status updates.
  // Later these values can be replaced with MQTT/backend data.
  useEffect(() => {
    const interval = setInterval(() => {
      setTemperature((value) =>
        Number((value + (Math.random() - 0.5) * 0.4).toFixed(1))
      );

      setHumidity((value) =>
        Math.max(
          40,
          Math.min(80, Math.round(value + (Math.random() - 0.5) * 2))
        )
      );
    }, 3000);

    return () => clearInterval(interval);
  }, []);

  function simulateAttack() {
    const newEvent: SecurityEvent = {
      id: Date.now(),
      time: new Date().toLocaleTimeString("en-IN", {
        hour12: false,
      }),
      type: "ML Intrusion Detected",
      device: `ATTACKER-${Math.floor(Math.random() * 99).toString().padStart(2, "0")}`,
      severity: "Critical",
      method: "UNSW-NB15 ML",
    };

    setEvents((current) => [newEvent, ...current].slice(0, 6));
    setAlerts((value) => value + 1);
  }

  function resetDashboard() {
    setAlerts(0);
    setEvents([]);
    setDevices(0);
  }

  return (
    <main className="min-h-screen bg-[#07111f] text-white">
      {/* Header */}
      <header className="border-b border-white/10 bg-[#0a1627]/95">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-6 py-5">
          <div className="flex items-center gap-4">
            <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-cyan-500/15 text-xl">
              🛡️
            </div>

            <div>
              <h1 className="text-xl font-bold tracking-wide">
                CipherMind AI
              </h1>
              <p className="text-xs text-slate-400">
                Intelligent IoT Cyber Defense Engine
              </p>
            </div>
          </div>

          <div className="flex items-center gap-4">
            <div className="hidden text-right sm:block">
              <p className="text-xs text-slate-500">SYSTEM STATUS</p>
              <p className="text-sm font-semibold text-emerald-400">
                {systemOnline ? "ONLINE" : "OFFLINE"}
              </p>
            </div>

            <div
              className={`h-3 w-3 rounded-full ${
                systemOnline ? "bg-emerald-400" : "bg-red-500"
              }`}
            />
          </div>
        </div>
      </header>

      <div className="mx-auto max-w-7xl px-6 py-8">
        {/* Page title */}
        <div className="mb-8 flex flex-col justify-between gap-4 md:flex-row md:items-end">
          <div>
            <p className="mb-2 text-sm font-medium text-cyan-400">
              SECURITY OPERATIONS CENTER
            </p>

            <h2 className="text-3xl font-bold tracking-tight">
              IoT Threat Detection Dashboard
            </h2>

            <p className="mt-2 text-sm text-slate-400">
              Real-time monitoring of connected devices and cyber threats.
            </p>
          </div>

          <div className="flex gap-3">
            <button
              onClick={simulateAttack}
              className="rounded-lg bg-red-500 px-4 py-2.5 text-sm font-semibold transition hover:bg-red-400"
            >
              Simulate Attack
            </button>

            <button
              onClick={resetDashboard}
              className="rounded-lg border border-white/10 bg-white/5 px-4 py-2.5 text-sm font-semibold text-slate-300 transition hover:bg-white/10"
            >
              Reset
            </button>
          </div>
        </div>

        {/* Status cards */}
        <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <StatusCard
            title="Connected Devices"
            value={devices}
            subtitle="Active IoT devices"
            icon="📡"
            accent="cyan"
          />

          <StatusCard
            title="Security Alerts"
            value={alerts}
            subtitle="Detected threats"
            icon="🚨"
            accent="red"
          />

          <StatusCard
            title="ML Detector"
            value={mlAvailable ? "ACTIVE" : "OFFLINE"}
            subtitle="UNSW-NB15 classifier"
            icon="🧠"
            accent="purple"
          />

          <StatusCard
            title="MQTT Engine"
            value={systemOnline ? "ONLINE" : "OFFLINE"}
            subtitle="Broker connection"
            icon="🔗"
            accent="green"
          />
        </section>

        {/* Main monitoring grid */}
        <section className="mt-6 grid gap-6 lg:grid-cols-3">
          {/* Sensor panel */}
          <div className="rounded-2xl border border-white/10 bg-[#0c1a2c] p-6 lg:col-span-2">
            <div className="mb-6 flex items-center justify-between">
              <div>
                <h3 className="font-semibold">Live Sensor Monitoring</h3>
                <p className="mt-1 text-xs text-slate-500">
                  PICO-W-001 • DHT22
                </p>
              </div>

              <span className="rounded-full bg-emerald-400/10 px-3 py-1 text-xs font-medium text-emerald-400">
                ● LIVE
              </span>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <SensorCard
                title="Temperature"
                value={`${temperature}°C`}
                status={
                  temperature >= 20 && temperature <= 35
                    ? "NORMAL"
                    : "WARNING"
                }
                icon="🌡️"
              />

              <SensorCard
                title="Humidity"
                value={`${humidity}%`}
                status={
                  humidity >= 40 && humidity <= 80 ? "NORMAL" : "WARNING"
                }
                icon="💧"
              />
            </div>

            <div className="mt-5 rounded-xl border border-white/5 bg-black/20 p-4">
              <div className="mb-3 flex justify-between text-xs">
                <span className="text-slate-400">Sensor transmission</span>
                <span className="text-cyan-400">Every 5 seconds</span>
              </div>

              <div className="h-2 overflow-hidden rounded-full bg-white/5">
                <div className="h-full w-[78%] rounded-full bg-cyan-400" />
              </div>
            </div>
          </div>

          {/* Detection modules */}
          <div className="rounded-2xl border border-white/10 bg-[#0c1a2c] p-6">
            <h3 className="font-semibold">Detection Modules</h3>
            <p className="mt-1 text-xs text-slate-500">
              Security engine components
            </p>

            <div className="mt-5 space-y-3">
              <ModuleStatus
                name="AuthGuard"
                description="Device authentication"
              />

              <ModuleStatus
                name="AnomalyDetector"
                description="Sensor anomaly analysis"
              />

              <ModuleStatus
                name="FloodDetector"
                description="MQTT message-rate analysis"
              />

              <ModuleStatus
                name="MLDetector"
                description="UNSW-NB15 classification"
              />

              <ModuleStatus
                name="AlertManager"
                description="Security alert processing"
              />
            </div>
          </div>
        </section>

        {/* Attack overview */}
        <section className="mt-6 grid gap-6 lg:grid-cols-3">
          <div className="rounded-2xl border border-white/10 bg-[#0c1a2c] p-6">
            <h3 className="font-semibold">Threat Distribution</h3>
            <p className="mt-1 text-xs text-slate-500">
              Current detection categories
            </p>

            <div className="mt-6 space-y-5">
              <ThreatBar
                name="ML Intrusions"
                value={45}
                count={5}
              />

              <ThreatBar
                name="Unauthorized Devices"
                value={27}
                count={3}
              />

              <ThreatBar
                name="Flood Attacks"
                value={18}
                count={2}
              />

              <ThreatBar
                name="Sensor Anomalies"
                value={10}
                count={1}
              />
            </div>
          </div>

          <div className="rounded-2xl border border-white/10 bg-[#0c1a2c] p-6 lg:col-span-2">
            <div className="mb-5 flex items-center justify-between">
              <div>
                <h3 className="font-semibold">Security Event Stream</h3>
                <p className="mt-1 text-xs text-slate-500">
                  Latest events detected by CipherMind AI
                </p>
              </div>

              <span className="text-xs text-slate-500">
                {events.length} events
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-white/10 text-xs text-slate-500">
                    <th className="pb-3">TIME</th>
                    <th className="pb-3">EVENT</th>
                    <th className="pb-3">DEVICE</th>
                    <th className="pb-3">METHOD</th>
                    <th className="pb-3">SEVERITY</th>
                  </tr>
                </thead>

                <tbody>
                  {events.map((event) => (
                    <tr
                      key={event.id}
                      className="border-b border-white/5 last:border-0"
                    >
                      <td className="py-4 text-xs text-slate-500">
                        {event.time}
                      </td>

                      <td className="py-4 font-medium">
                        {event.type}
                      </td>

                      <td className="py-4 font-mono text-xs text-cyan-300">
                        {event.device}
                      </td>

                      <td className="py-4 text-xs text-slate-400">
                        {event.method}
                      </td>

                      <td className="py-4">
                        <SeverityBadge severity={event.severity} />
                      </td>
                    </tr>
                  ))}

                  {events.length === 0 && (
                    <tr>
                      <td
                        colSpan={5}
                        className="py-10 text-center text-sm text-slate-500"
                      >
                        No security events detected.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        {/* Architecture */}
        <section className="mt-6 rounded-2xl border border-white/10 bg-[#0c1a2c] p-6">
          <h3 className="font-semibold">CipherMind Architecture</h3>
          <p className="mt-1 text-xs text-slate-500">
            IoT telemetry → MQTT → Detection Engine → Security Intelligence
          </p>

          <div className="mt-6 grid gap-3 md:grid-cols-5">
            <ArchitectureNode
              icon="📟"
              title="IoT Sensors"
              text="Raspberry Pi Pico W"
            />

            <Arrow />

            <ArchitectureNode
              icon="📡"
              title="MQTT"
              text="Mosquitto Broker"
            />

            <Arrow />

            <ArchitectureNode
              icon="🛡️"
              title="Detection Engine"
              text="Python Security Engine"
            />
          </div>

          <div className="mt-3 grid gap-3 md:grid-cols-5">
            <div />

            <div />

            <div />

            <Arrow />

            <ArchitectureNode
              icon="🧠"
              title="ML Intelligence"
              text="UNSW-NB15 Models"
            />
          </div>
        </section>

        {/* Footer */}
        <footer className="py-8 text-center text-xs text-slate-600">
          CipherMind AI • IoT Cyberattack Detection System • Local Monitoring
          Dashboard
        </footer>
      </div>
    </main>
  );
}

function StatusCard({
  title,
  value,
  subtitle,
  icon,
  accent,
}: {
  title: string;
  value: string | number;
  subtitle: string;
  icon: string;
  accent: string;
}) {
  const accentClasses: Record<string, string> = {
    cyan: "bg-cyan-400/10 text-cyan-400",
    red: "bg-red-400/10 text-red-400",
    purple: "bg-purple-400/10 text-purple-400",
    green: "bg-emerald-400/10 text-emerald-400",
  };

  return (
    <div className="rounded-2xl border border-white/10 bg-[#0c1a2c] p-5">
      <div className="flex items-start justify-between">
        <div>
          <p className="text-xs font-medium text-slate-500">{title}</p>
          <p className="mt-2 text-2xl font-bold">{value}</p>
          <p className="mt-1 text-xs text-slate-500">{subtitle}</p>
        </div>

        <div
          className={`flex h-10 w-10 items-center justify-center rounded-xl ${
            accentClasses[accent]
          }`}
        >
          {icon}
        </div>
      </div>
    </div>
  );
}

function SensorCard({
  title,
  value,
  status,
  icon,
}: {
  title: string;
  value: string;
  status: string;
  icon: string;
}) {
  return (
    <div className="rounded-xl border border-white/5 bg-black/20 p-5">
      <div className="flex items-center justify-between">
        <span className="text-sm text-slate-400">{title}</span>
        <span className="text-xl">{icon}</span>
      </div>

      <p className="mt-4 text-3xl font-bold">{value}</p>

      <p className="mt-2 text-xs font-medium text-emerald-400">
        ● {status}
      </p>
    </div>
  );
}

function ModuleStatus({
  name,
  description,
}: {
  name: string;
  description: string;
}) {
  return (
    <div className="flex items-center justify-between rounded-xl border border-white/5 bg-black/20 p-3">
      <div>
        <p className="text-sm font-medium">{name}</p>
        <p className="mt-0.5 text-[11px] text-slate-500">{description}</p>
      </div>

      <span className="rounded-full bg-emerald-400/10 px-2.5 py-1 text-[10px] font-semibold text-emerald-400">
        ACTIVE
      </span>
    </div>
  );
}

function ThreatBar({
  name,
  value,
  count,
}: {
  name: string;
  value: number;
  count: number;
}) {
  return (
    <div>
      <div className="mb-2 flex justify-between text-xs">
        <span className="text-slate-400">{name}</span>
        <span className="font-semibold text-white">{count}</span>
      </div>

      <div className="h-2 overflow-hidden rounded-full bg-white/5">
        <div
          className="h-full rounded-full bg-cyan-400"
          style={{ width: `${value}%` }}
        />
      </div>
    </div>
  );
}

function SeverityBadge({
  severity,
}: {
  severity: SecurityEvent["severity"];
}) {
  const classes = {
    Critical: "bg-red-500/10 text-red-400",
    High: "bg-orange-500/10 text-orange-400",
    Medium: "bg-yellow-500/10 text-yellow-400",
    Low: "bg-emerald-500/10 text-emerald-400",
  };

  return (
    <span
      className={`rounded-full px-2.5 py-1 text-[10px] font-semibold ${
        classes[severity]
      }`}
    >
      {severity.toUpperCase()}
    </span>
  );
}

function ArchitectureNode({
  icon,
  title,
  text,
}: {
  icon: string;
  title: string;
  text: string;
}) {
  return (
    <div className="rounded-xl border border-white/10 bg-black/20 p-4 text-center">
      <div className="text-2xl">{icon}</div>
      <p className="mt-2 text-sm font-semibold">{title}</p>
      <p className="mt-1 text-[10px] text-slate-500">{text}</p>
    </div>
  );
}

function Arrow() {
  return (
    <div className="hidden items-center justify-center text-xl text-cyan-500 md:flex">
      →
    </div>
  );
}

