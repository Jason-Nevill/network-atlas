export type Status = 'up' | 'warn' | 'down' | 'off' | 'new';
export interface Port { port: number; service: string; product: string }
export interface Card { id: number; source: string; name: string; speed: number | null; up: boolean; rx: number | null; tx: number | null }
export interface Device {
  id: number; name: string; label: string | null; names: Record<string, string>; ip: string | null; mac: string | null; is_randomized_mac: boolean; vendor: string; network: string | null;
  addresses: { ip: string; mac: string; version: number; first_seen: number; last_seen: number }[];
  category: string; kind: string; user_kind: string | null; brand: string; model: string; os: string; confidence: number; reason: string;
  evidence: { kind: string; weight: number; text: string; step: string }[]; services: string[]; ports: Port[]; notes: string; known: boolean; critical: boolean; hidden: boolean;
  parent: number | null; parent_by: string; parent_port: string; guest: string; status: Status; ms: number | null; new: boolean; first_seen: number; last_seen: number; changed: number;
  fingerprinted: number | null; uptime: number | null; history: ([number, number | null] | null)[]; interfaces: Card[];
}
export interface Progress { stage: number; of: number; text: string; done: number; total: number }
export interface Atlas {
  now: number; gateway: string | null; scanned: number | null; watched: number | null; blind: boolean; devices: Device[];
  events: { id: number; at: number; device: number | null; level: string; text: string }[];
  scans: { id: number; started: number; finished: number | null; trigger: string; found: number; new: number; problems: string[] }[];
  scanning: Progress | null; networks: string[]; sources: Record<string, boolean>; version: string; editable: boolean; demo: boolean;
  alerts: { channels: string[]; topics: string[]; error: string };
}
export interface Flow { id: number; device: number; source: string; name: string; speed: number | null; up: boolean; rx: number | null; tx: number | null; course: ([number, number] | null)[] }
