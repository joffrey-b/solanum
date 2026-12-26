import { useState } from "react";
import { createPortal } from "react-dom";
import { invoke } from "@tauri-apps/api/core";
import { Cpu, X, ArrowLeftRight, User, FolderPlus, Download, CheckSquare, Square, AlertTriangle } from "lucide-react";
import PasswordField from "./PasswordField";
import { exposureWarning, listensBeyondLoopback } from "../util/tunnelBind";
import { IS_ANDROID } from "../util/platform";
import SerialPortFields from "./SerialPortFields";
import { COMMON_SIZES, KEYBOARD_LAYOUTS, MAX_MONITORS, MAX_SIZE, MIN_SIZE, PERFORMANCES, RDP_PORT, isNotSsh } from "../util/rdpSettings";

// Shape returned by the `parse_ssh_config` backend command. One entry per
// non-wildcard alias resolved from the user's OpenSSH config.
/** The RDP settings the form shows as switches. */
type RdpSwitch = "hidpi" | "clipboard" | "files" | "sound";

type ImportedHost = {
  host_alias: string;
  hostname: string;
  port: number;
  user: string;
  identity_file: string | null;
  proxy_jump: string | null;
};

const AddNodePanel = ({ isOpen, onClose, newNode, setNewNode, onSave, credentials, sshKeys, folders, refreshFolders, refreshServers, servers, isEditMode, formError, isMobile }: any) => {
  const [isCreatingFolder, setIsCreatingFolder] = useState(false);
  // A serial server (COM port or /dev tty, schema 7): the SSH-only parts of
  // the form are hidden, and Rust clears them when saving whatever is sent.
  const isSerial = newNode.connectionType === "serial";
  // An RDP server (schema 8): address, port, a password login and display
  // settings; Rust clears the rest of SSH when saving.
  const isRdp = newNode.connectionType === "rdp";
  // Switching kind moves the port between the two usual ones and drops an
  // SSH key login, which RDP cannot use.
  const setKind = (kind: "ssh" | "serial" | "rdp") => {
    const port = kind === "rdp" && newNode.port === 22 ? RDP_PORT : kind === "ssh" && newNode.port === RDP_PORT ? 22 : newNode.port;
    const authType = kind === "rdp" && newNode.authType === "custom_key" ? "custom_pass" : newNode.authType;
    setNewNode({ ...newNode, connectionType: kind, port, authType });
  };
  const rdpSize = newNode.rdp?.width ? `${newNode.rdp.width}x${newNode.rdp.height}` : "fit";
  const rdpCustom = !!newNode.rdp?.width && !COMMON_SIZES.some(([w, h]) => w === newNode.rdp.width && h === newNode.rdp.height);
  const [newFolderName, setNewFolderName] = useState("");
  const [folderError, setFolderError] = useState<string | null>(null);

  // SSH-config import modal state. Lives here so it's colocated with the
  // "Add server" flow — the button that triggers it sits in this panel's
  // header. `hosts` is the raw list returned by parse_ssh_config; `selected`
  // is the subset of aliases the user ticked; `busy` blocks the import
  // button while add_server calls are inflight so the user can't double-fire.
  const [importOpen, setImportOpen] = useState(false);
  const [importLoading, setImportLoading] = useState(false);
  const [importBusy, setImportBusy] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);
  const [importHosts, setImportHosts] = useState<ImportedHost[]>([]);
  const [importSelected, setImportSelected] = useState<Set<string>>(new Set());
  // Source selector for the import modal. `ssh` = the on-disk OpenSSH
  // config (desktop only); `paste` = a text blob pasted from PuTTY /
  // MobaXterm / a JSON export — parsed by the auto-detecting Rust
  // command so the user doesn't have to say which client it came from.
  const [importSource, setImportSource] = useState<"ssh" | "paste">("ssh");
  const [importPasteText, setImportPasteText] = useState("");

  // Open the picker: fetch fresh from ~/.ssh/config every time so users who
  // edit the file between imports see current contents. We keep the modal
  // open on empty results so the user gets an explicit "nothing to import"
  // message rather than a silent no-op.
  // Open the modal and immediately try the SSH-config path — that's the
  // most common source on desktop. If it errors (no config file,
  // permissions), the user just switches to the "Paste" tab and drops in
  // their PuTTY/MobaXterm/JSON export instead. Android has no
  // ~/.ssh/config, so there the window opens on the paste source and
  // shows no tabs: an SSH-config tab could only show an error.
  const openImportModal = async () => {
    setImportOpen(true);
    setImportPasteText("");
    setImportError(null);
    setImportHosts([]);
    setImportSelected(new Set());
    if (IS_ANDROID) {
      setImportSource("paste");
      setImportLoading(false);
      return;
    }
    setImportSource("ssh");
    setImportLoading(true);
    try {
      const hosts = await invoke<ImportedHost[]>("parse_ssh_config");
      setImportHosts(hosts);
    } catch (e: any) {
      setImportError(typeof e === "string" ? e : (e?.message || String(e)));
    } finally {
      setImportLoading(false);
    }
  };

  // Parse whatever's in the textarea. Rust auto-detects the format so we
  // don't need three separate importers here.
  const parsePastedImport = async () => {
    setImportLoading(true);
    setImportError(null);
    setImportHosts([]);
    setImportSelected(new Set());
    try {
      const hosts = await invoke<ImportedHost[]>("parse_client_import", { text: importPasteText });
      setImportHosts(hosts);
    } catch (e: any) {
      setImportError(typeof e === "string" ? e : (e?.message || String(e)));
    } finally {
      setImportLoading(false);
    }
  };

  const switchImportSource = async (next: "ssh" | "paste") => {
    if (importBusy || importSource === next) return;
    setImportSource(next);
    setImportError(null);
    setImportHosts([]);
    setImportSelected(new Set());
    if (next === "ssh") {
      setImportLoading(true);
      try {
        const hosts = await invoke<ImportedHost[]>("parse_ssh_config");
        setImportHosts(hosts);
      } catch (e: any) {
        setImportError(typeof e === "string" ? e : (e?.message || String(e)));
      } finally {
        setImportLoading(false);
      }
    }
  };

  const closeImportModal = () => {
    if (importBusy) return;
    setImportOpen(false);
    setImportError(null);
    setImportHosts([]);
    setImportSelected(new Set());
    setImportPasteText("");
  };

  const toggleSelectAll = () => {
    if (importSelected.size === importHosts.length) {
      setImportSelected(new Set());
    } else {
      setImportSelected(new Set(importHosts.map((h) => h.host_alias)));
    }
  };

  const toggleOne = (alias: string) => {
    setImportSelected((prev) => {
      const next = new Set(prev);
      if (next.has(alias)) next.delete(alias);
      else next.add(alias);
      return next;
    });
  };

  // Fire one `save_server` per selected host. We use auth_type "custom_pass"
  // with empty password so the row is valid but non-connecting until the
  // user edits it — matches the spec that key/password stay unset. Errors
  // per-host are surfaced but don't abort the batch; the modal shows how
  // many landed and how many failed.
  const importSelectedHosts = async () => {
    if (importSelected.size === 0 || importBusy) return;
    setImportBusy(true);
    setImportError(null);
    let ok = 0;
    let failed = 0;
    let lastErr: string | null = null;
    let notWritten: string | null = null;
    for (const host of importHosts) {
      if (!importSelected.has(host.host_alias)) continue;
      try {
        const saved = await invoke<{ id: number; persistError: string | null }>("save_server", {
          request: {
            id: null,
            name: host.host_alias,
            host: host.hostname || host.host_alias,
            port: host.port || 22,
            username: (host.user && host.user.trim()) ? host.user.trim() : "root",
            password: null,
            credentialId: null,
            folderId: null,
            proxyType: "none",
            proxyHost: "",
            proxyPort: 1080,
            tunnels: [],
            authType: "custom_pass",
            keyId: null,
            mirrors: [],
            color: null,
            jumpHostId: null,
          },
        });
        if (saved.persistError) notWritten = saved.persistError;
        ok++;
      } catch (e: any) {
        failed++;
        lastErr = typeof e === "string" ? e : (e?.message || String(e));
      }
    }
    setImportBusy(false);
    if (failed > 0) {
      setImportError(`${ok} imported, ${failed} failed${lastErr ? `: ${lastErr}` : ""}`);
    } else if (notWritten) {
      setImportError(`${ok} imported for this session, but the profile file could not be written: ${notWritten}`);
    }
    if (refreshServers) {
      try { await refreshServers(); } catch { /* refresh failure isn't fatal */ }
    }
    if (failed === 0 && !notWritten) {
      closeImportModal();
    }
  };

  const handleCreateFolder = async () => {
    if (!newFolderName.trim()) return;
    setFolderError(null);
    try {
      await invoke("add_folder", { name: newFolderName, parentId: null });
      setNewFolderName("");
      setIsCreatingFolder(false);
      refreshFolders();
    } catch (e) {
      setFolderError(`Could not create the folder: ${e}`);
    }
  };

  const updateTunnel = (idx: number, field: string, value: string) => {
    const newT = [...newNode.tunnels];
    newT[idx][field] = value;
    setNewNode({ ...newNode, tunnels: newT });
  };

  return (
    // Mounted only while open (DesktopApp), so the form and a revealed
    // password go away with it (F-022); `isOpen` is kept for callers.
    <div className={`fixed inset-0 z-50 flex justify-end ${isOpen ? 'bg-black/60 backdrop-blur-sm backdrop-in' : 'hidden'}`} onClick={onClose}>
      <div className={`w-full ${isMobile ? 'max-w-full' : 'max-w-[450px]'} bg-background border-l border-white/5 shadow-2xl h-full flex flex-col slide-over-in`} onClick={(e) => e.stopPropagation()}>

        {/* Header */}
        <div className="flex justify-between items-center p-6 border-b border-white/5 shrink-0">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 bg-primary/10 rounded-lg flex items-center justify-center text-primary shadow-inner border border-primary/20">
              <Cpu size={16} />
            </div>
            <h2 className="text-[14px] font-bold text-white tracking-tight">Server details</h2>
          </div>
          <div className="flex items-center gap-2">
            {/* Import only makes sense when creating a fresh row — editing an
                existing server is a rename/reconfigure flow, not an import.
                Available on Android too, where the window offers only the
                "Paste PuTTY / MobaXterm / JSON" source (no ~/.ssh/config). */}
            {!isEditMode && !isSerial && !isRdp && (
              <button
                onClick={openImportModal}
                title="Import hosts from an OpenSSH config (~/.ssh/config), PuTTY (.reg export), MobaXterm (.mxtsessions) or a JSON list"
                className="h-8 px-2.5 flex items-center gap-1.5 text-[11px] font-bold text-primary bg-primary/10 border border-primary/30 hover:bg-primary/20 rounded-xl transition-all"
              >
                <Download size={12} />
                Import hosts
              </button>
            )}
            <button onClick={onClose} className="w-8 h-8 flex items-center justify-center text-zinc-500 hover:text-white bg-black border border-white/5 hover:bg-white/10 rounded-xl transition-all shadow-inner">
              <X size={16} />
            </button>
          </div>
        </div>

        {/* Scrollable Content */}
        <div className="p-6 flex-1 overflow-y-auto custom-scrollbar space-y-6">
          {formError && <div className="p-3 bg-red-500/10 border border-red-500/20 rounded-xl text-red-500 text-[12px] font-bold">{formError}</div>}

          {/* SSH, a serial port or RDP. Android has no serial port an app may
              open (owner decision 2026-11-13): there a serial server made on a
              computer shows what it is, without the choice. */}
          <div className="flex items-center gap-1 p-1 bg-[#1a1a1e] rounded-lg border border-white/10 w-fit" role="radiogroup" aria-label="Connection">
            {(!IS_ANDROID ? (["ssh", "serial", "rdp"] as const) : isSerial ? (["serial"] as const) : (["ssh", "rdp"] as const)).map((kind) => (
              <button
                key={kind}
                type="button"
                role="radio"
                aria-checked={newNode.connectionType === kind}
                onClick={() => setKind(kind)}
                className={`h-7 px-3 rounded-md text-[10.5px] font-bold uppercase tracking-wider transition-all ${
                  newNode.connectionType === kind
                    ? "bg-primary/15 text-primary border border-primary/30"
                    : "text-zinc-400 border border-transparent hover:text-white hover:bg-white/[0.04]"
                }`}
              >
                {kind === "ssh" ? "SSH" : kind === "serial" ? "Serial" : "RDP"}
              </button>
            ))}
          </div>

          <div className="grid grid-cols-1 gap-4">
            <div className="space-y-1.5">
              <label className="text-[11px] font-bold text-zinc-400 ml-1">Name</label>
              <input type="text" className="w-full h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-white border border-white/10 outline-none focus:border-primary/50 focus:bg-[#232328] transition-all shadow-inner" placeholder="e.g. Work server" value={newNode.name} onChange={e => setNewNode({ ...newNode, name: e.target.value })} />
            </div>

            <div className="space-y-1.5">
              <label className="text-[11px] font-bold text-zinc-400 ml-1">Folder</label>
              {!isCreatingFolder ? (
                <div className="flex gap-2">
                  <select className="flex-1 h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-white border border-white/10 outline-none focus:border-primary/50 focus:bg-[#232328] transition-all shadow-inner" value={newNode.folderId} onChange={e => setNewNode({ ...newNode, folderId: e.target.value })}>
                    <option value="" className="bg-[#1a1a1e] text-zinc-500">-- Root --</option>
                    {folders?.map((f: any) => <option key={f.id} value={f.id.toString()} className="bg-[#1a1a1e] text-white">{f.name}</option>)}
                  </select>
                  <button onClick={() => setIsCreatingFolder(true)} className="w-9 h-9 bg-white/5 border border-white/10 rounded-lg text-primary hover:bg-white/10 transition-all flex items-center justify-center shrink-0">
                    <FolderPlus size={14} />
                  </button>
                </div>
              ) : (
                <div className="flex gap-2 animate-in fade-in">
                  <input type="text" className="flex-1 h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-white border border-white/10 outline-none focus:border-primary/50 transition-all shadow-inner" placeholder="Folder name…" value={newFolderName} onChange={e => setNewFolderName(e.target.value)} onKeyDown={e => e.key === 'Enter' && handleCreateFolder()} />
                  <button onClick={handleCreateFolder} className="h-9 px-3 bg-primary text-black font-bold text-[12px] rounded-lg hover:bg-primary transition-all">Add</button>
                  <button onClick={() => { setIsCreatingFolder(false); setFolderError(null); }} className="w-9 h-9 bg-white/5 text-zinc-400 rounded-lg hover:bg-white/10 transition-all flex justify-center items-center shrink-0"><X size={14} /></button>
                </div>
              )}
              {folderError && <p className="text-[11px] text-rose-300 ml-1">{folderError}</p>}
            </div>

            <div className="space-y-1.5">
              <label className="text-[11px] font-bold text-zinc-400 ml-1">Tag colour</label>
              <div className="flex items-center gap-2 flex-wrap">
                {[
                  { name: "Default", value: null,      cls: "bg-zinc-500" },
                  { name: "Rose",    value: "#f43f5e", cls: "bg-rose-500" },
                  { name: "Amber",   value: "#f59e0b", cls: "bg-amber-500" },
                  { name: "Emerald", value: "#10b981", cls: "bg-emerald-500" },
                  { name: "Sky",     value: "#0ea5e9", cls: "bg-sky-500" },
                  { name: "Indigo",  value: "#6366f1", cls: "bg-indigo-500" },
                  { name: "Fuchsia", value: "#d946ef", cls: "bg-fuchsia-500" },
                  { name: "Slate",   value: "#64748b", cls: "bg-slate-500" },
                ].map((p) => {
                  const selected = (newNode.color ?? null) === p.value;
                  return (
                    <button
                      key={p.name}
                      type="button"
                      title={p.name}
                      onClick={() => setNewNode({ ...newNode, color: p.value })}
                      className={`w-6 h-6 rounded-full ${p.cls} ring-2 ring-transparent hover:ring-white/30 transition-all ${selected ? "ring-white" : ""}`}
                    />
                  );
                })}
              </div>
            </div>

            {isSerial ? (
              <SerialPortFields
                value={newNode.serial}
                onChange={(serial) => setNewNode({ ...newNode, serial })}
                inputClass="w-full h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-white border border-white/10 outline-none focus:border-primary/50 focus:bg-[#232328] transition-all shadow-inner"
                labelClass="text-[11px] font-bold text-zinc-400 ml-1"
              />
            ) : (
            <div className="grid grid-cols-4 gap-4">
              <div className="col-span-3 space-y-1.5">
                <label className="text-[11px] font-bold text-zinc-400 ml-1">Host</label>
                <input type="text" className="w-full h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-white border border-white/10 outline-none focus:border-primary/50 focus:bg-[#232328] transition-all shadow-inner" placeholder="192.168.1.1 or example.com" value={newNode.host} onChange={e => setNewNode({ ...newNode, host: e.target.value })} />
              </div>
              <div className="space-y-1.5">
                <label className="text-[11px] font-bold text-zinc-400 ml-1">Port</label>
                <input type="number" className="w-full h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-white border border-white/10 outline-none focus:border-primary/50 focus:bg-[#232328] transition-all shadow-inner" value={Number.isNaN(newNode.port) ? "" : newNode.port} onChange={e => setNewNode({ ...newNode, port: parseInt(e.target.value, 10) })} />
              </div>
            </div>
            )}

          </div>

          {/* How to log in: SSH only. */}
          {!isSerial && (
          <div className="pt-5 border-t border-white/5 space-y-4">
            <div className="flex justify-between items-center">
              <label className="text-[11px] font-bold text-zinc-400">How to log in</label>
              <select
                className="bg-transparent text-[12px] font-bold text-primary outline-none cursor-pointer"
                value={newNode.authType}
                onChange={(e) => setNewNode({ ...newNode, authType: e.target.value })}
              >
                <option value="vault" className="bg-[#121215] text-primary">Use a saved login</option>
                <option value="custom_pass" className="bg-[#121215] text-primary">Type a password</option>
                {!isRdp && <option value="custom_key" className="bg-[#121215] text-primary">Use an SSH key</option>}
              </select>
            </div>

            {newNode.authType === 'vault' && (() => {
              const selectedCred = credentials?.find((c: any) => c.id?.toString() === newNode.credentialId?.toString());
              return (
                <div className="space-y-3 animate-in fade-in slide-in-from-top-1">
                  <div className="space-y-1.5">
                    <label className="text-[11px] font-bold text-zinc-400 ml-1">Saved login</label>
                    <select className="w-full h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-zinc-300 border border-white/10 outline-none focus:border-primary/50 transition-all shadow-inner" value={newNode.credentialId} onChange={e => setNewNode({ ...newNode, credentialId: e.target.value })}>
                      <option value="" className="bg-[#1a1a1e] text-zinc-500">-- Pick one --</option>
                      {credentials?.filter((c: any) => !isRdp || c.auth_type !== 'key').map((c: any) => <option key={c.id} value={c.id.toString()} className="bg-[#1a1a1e] text-zinc-300">{c.name} ({c.username})</option>)}
                    </select>
                  </div>
                  {selectedCred && (
                    <div className="px-3 py-2 bg-primary/5 border border-primary/20 rounded-lg text-[11px] font-mono text-zinc-300 flex items-center gap-2">
                      <User size={11} className="text-primary shrink-0" />
                      <span className="text-zinc-500">Sign in as</span>
                      <span className="text-primary font-bold">{selectedCred.username || "—"}</span>
                      <span className="text-zinc-600 ml-auto text-[10px]">{selectedCred.auth_type === 'key' ? 'using key' : 'using password'}</span>
                    </div>
                  )}
                </div>
              );
            })()}

            {newNode.authType === 'custom_pass' && (
              <div className="space-y-3 animate-in fade-in">
                <div className="space-y-1.5">
                  <label className="text-[11px] font-bold text-zinc-400 ml-1">Username</label>
                  <input type="text" placeholder={isRdp ? "user, DOMAIN\\user or user@domain" : "root"} value={newNode.username || ""} onChange={e => setNewNode({ ...newNode, username: e.target.value })} className="w-full h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-white border border-white/10 outline-none focus:border-primary/50 transition-all shadow-inner" />
                </div>
                <div className="space-y-1.5">
                  <label className="text-[11px] font-bold text-zinc-400 ml-1">Password</label>
                  <PasswordField
                    value={newNode.password || ""}
                    onChange={(v) => setNewNode({ ...newNode, password: v, password_dirty: true })}
                    className="w-full h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-white border border-white/10 outline-none focus:border-primary/50 transition-all shadow-inner"
                    placeholder={isRdp ? "Leave empty to be asked when connecting" : "••••••"}
                  />
                </div>
              </div>
            )}

            {newNode.authType === 'custom_key' && (
              <div className="space-y-3 animate-in fade-in">
                <div className="space-y-1.5">
                  <label className="text-[11px] font-bold text-zinc-400 ml-1">Username</label>
                  <input type="text" placeholder="root" value={newNode.username || ""} onChange={e => setNewNode({ ...newNode, username: e.target.value })} className="w-full h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-white border border-white/10 outline-none focus:border-primary/50 transition-all shadow-inner" />
                </div>
                <div className="space-y-1.5">
                  <label className="text-[11px] font-bold text-zinc-400 ml-1">SSH key</label>
                  <select className="w-full h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-zinc-300 border border-white/10 outline-none focus:border-primary/50 transition-all shadow-inner" value={newNode.keyId} onChange={e => setNewNode({ ...newNode, keyId: e.target.value })}>
                    <option value="" className="bg-[#1a1a1e] text-zinc-500">-- Pick a key --</option>
                    {sshKeys?.map((k: any) => <option key={k.id} value={k.id.toString()} className="bg-[#1a1a1e] text-zinc-300">{k.name}</option>)}
                  </select>
                </div>
              </div>
            )}
          </div>
          )}

          {/* RDP: the desktop's size and how the login is protected. */}
          {isRdp && (
          <div className="pt-5 border-t border-white/5 space-y-4">
            <div className="flex justify-between items-center gap-3">
              <label className="text-[11px] font-bold text-zinc-400 shrink-0">Desktop size</label>
              <select
                className="flex-1 min-w-0 max-w-[220px] h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-zinc-300 border border-white/10 outline-none focus:border-primary/50 transition-all shadow-inner"
                value={rdpCustom ? "custom" : rdpSize}
                onChange={(e) => {
                  const v = e.target.value;
                  if (v === "fit") setNewNode({ ...newNode, rdp: { ...newNode.rdp, width: 0, height: 0 } });
                  else if (v === "custom") setNewNode({ ...newNode, rdp: { ...newNode.rdp, width: newNode.rdp.width || 1024, height: newNode.rdp.height || 768 } });
                  else {
                    const [w, h] = v.split("x").map((n) => parseInt(n, 10));
                    setNewNode({ ...newNode, rdp: { ...newNode.rdp, width: w, height: h } });
                  }
                }}
              >
                <option value="fit" className="bg-[#1a1a1e]">{IS_ANDROID ? "Fit the screen" : "Fit the tab"}</option>
                {COMMON_SIZES.map(([w, h]) => <option key={`${w}x${h}`} value={`${w}x${h}`} className="bg-[#1a1a1e]">{w} × {h}</option>)}
                <option value="custom" className="bg-[#1a1a1e]">Other size…</option>
              </select>
            </div>
            {rdpCustom && (
              <div className="grid grid-cols-2 gap-3 animate-in fade-in">
                {(["width", "height"] as const).map((side) => (
                  <div key={side} className="space-y-1.5">
                    <label className="text-[11px] font-bold text-zinc-400 ml-1">{side === "width" ? "Width" : "Height"}</label>
                    <input
                      type="number"
                      min={MIN_SIZE}
                      max={MAX_SIZE}
                      className="w-full h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-white border border-white/10 outline-none focus:border-primary/50 transition-all shadow-inner"
                      value={Number.isNaN(newNode.rdp[side]) ? "" : newNode.rdp[side]}
                      onChange={(e) => setNewNode({ ...newNode, rdp: { ...newNode.rdp, [side]: parseInt(e.target.value, 10) } })}
                    />
                  </div>
                ))}
              </div>
            )}
            <p className="text-[10.5px] text-zinc-500 leading-snug -mt-1">
              {newNode.rdp?.width
                ? "The desktop keeps this size; a smaller tab shows it scaled down."
                : IS_ANDROID
                ? "The desktop takes the shape of this screen held sideways, however you hold it."
                : "The desktop takes the tab's size when you connect."}
            </p>
            <div className="flex items-center justify-between gap-3">
              <div className="min-w-0">
                <div className="text-[11px] font-bold text-zinc-300">Require NLA</div>
                <div className="text-[10.5px] text-zinc-500 leading-snug">
                  Network Level Authentication: the login is checked before the server starts a session, and the server cannot lower it to plain TLS. Turn off only for servers without NLA, such as xrdp.
                </div>
              </div>
              <button
                type="button"
                onClick={() => setNewNode({ ...newNode, rdp: { ...newNode.rdp, nla: !newNode.rdp.nla } })}
                role="switch"
                aria-label="Require NLA"
                aria-checked={!!newNode.rdp?.nla}
                className={`relative shrink-0 w-11 h-6 rounded-full transition-colors ${newNode.rdp?.nla ? "bg-primary" : "bg-amber-500"}`}
              >
                <span className={`absolute top-0.5 left-0.5 w-5 h-5 bg-zinc-100 rounded-full shadow transition-transform ${newNode.rdp?.nla ? "translate-x-5" : "translate-x-0"}`} />
              </button>
            </div>
            {([
              ["hidpi", "Match this screen's scale", IS_ANDROID
                ? "The desktop uses the screen's own pixels and Windows' scaling, so text is sharp. Turn it off for xrdp, which does not scale: the desktop then has fewer, larger pixels, which also helps on a slow link."
                : "On a scaled screen (125 %, 150 %…), a desktop that fits the tab uses the screen's own pixels and Windows' scaling, so text is sharp at its usual size."],
              ["clipboard", "Share the clipboard", IS_ANDROID
                ? "Text goes both ways. The server gets the text in your clipboard each time you come back to its desktop, and can put text in your clipboard while you use it."
                : "Text and pictures go both ways. The server gets what is in your clipboard each time you come back to its desktop, and can put text or pictures in your clipboard while you use it."],
              ...(newNode.rdp?.clipboard && !IS_ANDROID
                ? [["files", "Files in the clipboard", "Copy files here and paste them there (Ctrl+C, Ctrl+V), and back. The server can fetch the files you copied each time you come back to its desktop; files copied there are fetched while you use it, ready to paste."]]
                : []),
              ["sound", "Play the server's sound", `The remote desktop's sound plays on this ${IS_ANDROID ? "device" : "computer"}.`],
            ] as [RdpSwitch, string, string][]).map(([key, label, hint]) => (
              <div key={key} className="flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-[11px] font-bold text-zinc-300">{label}</div>
                  <div className="text-[10.5px] text-zinc-500 leading-snug">{hint}</div>
                </div>
                <button
                  type="button"
                  onClick={() => setNewNode({ ...newNode, rdp: { ...newNode.rdp, [key]: !newNode.rdp[key] } })}
                  role="switch"
                  aria-label={label}
                  aria-checked={!!newNode.rdp?.[key]}
                  className={`relative shrink-0 w-11 h-6 rounded-full transition-colors ${newNode.rdp?.[key] ? "bg-primary" : "bg-white/10"}`}
                >
                  <span className={`absolute top-0.5 left-0.5 w-5 h-5 bg-zinc-100 rounded-full shadow transition-transform ${newNode.rdp?.[key] ? "translate-x-5" : "translate-x-0"}`} />
                </button>
              </div>
            ))}
            {/* Monitors: the tab, and the others in windows of their own
                (Windows maximises and snaps per monitor). Not on Android, nor
                is the shared folder below: their saved values stay. */}
            {!IS_ANDROID && <div className="space-y-1">
              <div className="flex justify-between items-center gap-3">
                <label className="text-[11px] font-bold text-zinc-400 shrink-0">Monitors</label>
                <select
                  className="flex-1 min-w-0 max-w-[220px] h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-zinc-300 border border-white/10 outline-none focus:border-primary/50 transition-all shadow-inner"
                  value={newNode.rdp?.monitors ?? 1}
                  onChange={(e) => setNewNode({ ...newNode, rdp: { ...newNode.rdp, monitors: parseInt(e.target.value, 10) } })}
                >
                  {Array.from({ length: MAX_MONITORS }, (_, i) => i + 1).map((n) => (
                    <option key={n} value={n} className="bg-[#1a1a1e]">{n === 1 ? "1 (the tab)" : `${n} (the tab and ${n - 1} window${n > 2 ? "s" : ""})`}</option>
                  ))}
                </select>
              </div>
              <p className="text-[10.5px] text-zinc-500 leading-snug">
                The server sees real monitors: windows maximise and snap on each. Each one after the first opens in a window of its own, which you can put on another screen and make full screen.
              </p>
            </div>}
            {/* The layout the server applies to the keys (sent as physical
                keys). Windows has its own; xrdp would take US. */}
            <div className="space-y-1">
              <div className="flex justify-between items-center gap-3">
                <label className="text-[11px] font-bold text-zinc-400 shrink-0">Keyboard layout</label>
                <select
                  className="flex-1 min-w-0 max-w-[220px] h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-zinc-300 border border-white/10 outline-none focus:border-primary/50 transition-all shadow-inner"
                  value={newNode.rdp?.keyboardLayout ?? 0}
                  onChange={(e) => setNewNode({ ...newNode, rdp: { ...newNode.rdp, keyboardLayout: Number(e.target.value) } })}
                >
                  <option value={0} className="bg-[#1a1a1e]">{IS_ANDROID ? "Your phone's language" : "The server's own"}</option>
                  {KEYBOARD_LAYOUTS.map((k) => (
                    <option key={k.id} value={k.id} className="bg-[#1a1a1e]">{k.label}</option>
                  ))}
                </select>
              </div>
              <p className="text-[10.5px] text-zinc-500 leading-snug">
                {IS_ANDROID
                  ? "The server is told this layout: shortcuts press its keys, and so does all typing on a server that takes no characters. Choose another if they come out wrong."
                  : "Choose your keyboard's layout if the server types the wrong characters: xrdp otherwise uses US English. Windows uses its own unless you choose one, which it then loads for the session."}
              </p>
            </div>
            {/* A folder of this computer the server sees as a drive. Rust
                checks it again when connecting (not your home folder, not a
                system folder), and refuses writes unless they are allowed. */}
            {!IS_ANDROID && <div className="space-y-1.5">
              <div className="flex justify-between items-center gap-3">
                <label className="text-[11px] font-bold text-zinc-400 shrink-0">Shared folder</label>
                <div className="flex items-center gap-2 min-w-0">
                  <span className={`truncate font-mono text-[11px] ${newNode.rdp?.drive ? "text-zinc-300" : "text-zinc-600"}`} title={newNode.rdp?.drive || undefined}>
                    {newNode.rdp?.drive || "None"}
                  </span>
                  <button
                    type="button"
                    onClick={async () => {
                      try {
                        const picked: string | null = await invoke("pick_local_directory");
                        if (picked) setNewNode({ ...newNode, rdp: { ...newNode.rdp, drive: picked } });
                      } catch {
                        /* no folder picked */
                      }
                    }}
                    className="h-7 px-2.5 shrink-0 rounded-md text-[11px] font-bold text-zinc-300 border border-white/10 hover:bg-white/10 transition-all"
                  >
                    Browse…
                  </button>
                  {newNode.rdp?.drive && (
                    <button
                      type="button"
                      onClick={() => setNewNode({ ...newNode, rdp: { ...newNode.rdp, drive: "", driveWritable: false } })}
                      className="h-7 px-2.5 shrink-0 rounded-md text-[11px] font-bold text-zinc-400 border border-white/10 hover:text-red-400 hover:bg-white/10 transition-all"
                    >
                      Remove
                    </button>
                  )}
                </div>
              </div>
              <p className="text-[10.5px] text-zinc-500 leading-snug">
                The server sees this folder as a drive, read-only unless you allow writing. Your home folder, a folder holding it, system folders, and folders that hold start-up folders, SSH keys and the like (~/.config, or Documents and AppData on Windows) cannot be shared: share a folder inside them. With writing allowed, the server can change anything in it.
              </p>
              {newNode.rdp?.drive && (
                <div className="flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-[11px] font-bold text-zinc-300">Let the server change files</div>
                    <div className="text-[10.5px] text-zinc-500 leading-snug">It can then change, create and delete files in this folder.</div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setNewNode({ ...newNode, rdp: { ...newNode.rdp, driveWritable: !newNode.rdp.driveWritable } })}
                    role="switch"
                    aria-label="Let the server change files"
                    aria-checked={!!newNode.rdp?.driveWritable}
                    className={`relative shrink-0 w-11 h-6 rounded-full transition-colors ${newNode.rdp?.driveWritable ? "bg-amber-500" : "bg-white/10"}`}
                  >
                    <span className={`absolute top-0.5 left-0.5 w-5 h-5 bg-zinc-100 rounded-full shadow transition-transform ${newNode.rdp?.driveWritable ? "translate-x-5" : "translate-x-0"}`} />
                  </button>
                </div>
              )}
            </div>}
            <div className="space-y-1">
              <div className="flex justify-between items-center gap-3">
                <label className="text-[11px] font-bold text-zinc-400 shrink-0">Performance</label>
                <select
                  className="flex-1 min-w-0 max-w-[220px] h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-zinc-300 border border-white/10 outline-none focus:border-primary/50 transition-all shadow-inner"
                  value={newNode.rdp?.performance ?? "balanced"}
                  onChange={(e) => setNewNode({ ...newNode, rdp: { ...newNode.rdp, performance: e.target.value } })}
                >
                  {PERFORMANCES.map((p) => <option key={p.value} value={p.value} className="bg-[#1a1a1e]">{p.label}</option>)}
                </select>
              </div>
              <p className="text-[10.5px] text-zinc-500 leading-snug">{PERFORMANCES.find((p) => p.value === newNode.rdp?.performance)?.hint}</p>
            </div>
            {/* Through an SSH server (`ssh -J`): reach a desktop that is not
                exposed, over that server's encrypted connection. */}
            <div className="space-y-1">
              <div className="flex justify-between items-center gap-3">
                <label className="text-[11px] font-bold text-zinc-400 shrink-0">Jump via</label>
                <select
                  className="flex-1 min-w-0 h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-zinc-300 border border-white/10 outline-none focus:border-primary/50 focus:bg-[#232328] transition-all shadow-inner"
                  value={newNode.jumpHostId || ""}
                  onChange={(e) => setNewNode({ ...newNode, jumpHostId: e.target.value })}
                >
                  <option value="" className="bg-[#1a1a1e] text-zinc-500">Direct — no jump host</option>
                  {(servers || [])
                    .filter((s: any) => s.id !== newNode.id && !isNotSsh(s))
                    .map((s: any) => (
                      <option key={s.id} value={s.id.toString()} className="bg-[#1a1a1e] text-zinc-300">
                        {s.name} ({s.host})
                      </option>
                    ))}
                </select>
              </div>
              {newNode.jumpHostId && (
                <p className="text-[10.5px] text-zinc-500 leading-snug">
                  The jump host's key must already be trusted and its login saved (connect to it once in an SSH tab): no question can be asked on the way.
                </p>
              )}
            </div>
          </div>
          )}

          <div className="pt-5 border-t border-white/5 space-y-4">
            {/* Proxy, jump host, algorithms, terminal only, tunnels and mirrors belong to SSH. */}
            {!isSerial && !isRdp && (<>
            <div className="flex justify-between items-center">
              <label className="text-[11px] font-bold text-zinc-400">Proxy</label>
              <select className="bg-transparent text-[12px] font-bold text-zinc-300 outline-none cursor-pointer" value={newNode.proxyType} onChange={e => setNewNode({ ...newNode, proxyType: e.target.value })}>
                <option value="none" className="bg-[#121215] text-zinc-400">No proxy</option>
                <option value="socks5" className="bg-[#121215] text-zinc-400">SOCKS5</option>
                <option value="http" className="bg-[#121215] text-zinc-400">HTTP</option>
              </select>
            </div>

            {newNode.proxyType !== 'none' && (
              <div className="grid grid-cols-4 gap-3 animate-in fade-in">
                <input
                  className="col-span-3 h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-white border border-white/10 outline-none focus:border-primary/50 transition-all shadow-inner"
                  placeholder="Proxy Host"
                  value={newNode.proxyHost || ""}
                  onChange={e => setNewNode({ ...newNode, proxyHost: e.target.value })}
                />
                <input
                  type="number"
                  className="h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-white border border-white/10 outline-none focus:border-primary/50 transition-all shadow-inner"
                  placeholder="Port"
                  value={newNode.proxyPort || ""}
                  onChange={e => setNewNode({ ...newNode, proxyPort: parseInt(e.target.value) || 0 })}
                />
              </div>
            )}

            {/* ProxyJump — bounce through another saved node to reach this one
                (like `ssh -J bastion target`). Distinct from the SOCKS/HTTP
                proxy above: that's a plain TCP proxy, this is a full SSH hop
                that opens a direct-tcpip channel to the target. Self is filtered
                out so a node can't jump through itself. */}
            <div className="flex justify-between items-center gap-3">
              <label className="text-[11px] font-bold text-zinc-400 shrink-0">Jump via</label>
              <select
                className="flex-1 min-w-0 h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-zinc-300 border border-white/10 outline-none focus:border-primary/50 focus:bg-[#232328] transition-all shadow-inner"
                value={newNode.jumpHostId || ""}
                onChange={e => setNewNode({ ...newNode, jumpHostId: e.target.value })}
              >
                <option value="" className="bg-[#1a1a1e] text-zinc-500">Direct — no jump host</option>
                {(servers || [])
                  .filter((s: any) => s.id !== newNode.id && !isNotSsh(s))
                  .map((s: any) => (
                    <option key={s.id} value={s.id.toString()} className="bg-[#1a1a1e] text-zinc-300">
                      {s.name} ({s.host})
                    </option>
                  ))}
              </select>
            </div>

            {/* Legacy algorithms — per-node opt-in, off by default. Old servers
                that offer nothing newer need SHA-1 key exchange / MACs or
                ssh-rsa signatures; every other server must not be allowed to
                negotiate them. A connection that uses one says so in its log. */}
            <div className="flex items-center justify-between gap-3">
              <div className="min-w-0">
                <div className="text-[11px] font-bold text-zinc-300">Allow legacy algorithms</div>
                <div className="text-[10.5px] text-zinc-500 leading-snug">
                  Only for old servers that offer nothing newer: SHA-1 key exchange and MACs, ssh-rsa (SHA-1) signatures. Leave off otherwise.
                </div>
              </div>
              <button
                type="button"
                onClick={() => setNewNode({ ...newNode, legacyAlgorithms: !newNode.legacyAlgorithms })}
                role="switch"
                aria-checked={!!newNode.legacyAlgorithms}
                className={`relative shrink-0 w-11 h-6 rounded-full transition-colors ${
                  newNode.legacyAlgorithms ? "bg-amber-500" : "bg-white/10"
                }`}
              >
                <span
                  className={`absolute top-0.5 left-0.5 w-5 h-5 bg-zinc-100 rounded-full shadow transition-transform ${
                    newNode.legacyAlgorithms ? "translate-x-5" : "translate-x-0"
                  }`}
                />
              </button>
            </div>

            {/* Compress: zlib after login, for this server's own connections (a
                jump host's never are). Applies from the node's next connection. */}
            <div className="flex items-center justify-between gap-3">
              <div className="min-w-0">
                <div className="text-[11px] font-bold text-zinc-300">Compress</div>
                <div className="text-[10.5px] text-zinc-500 leading-snug">
                  For text over a slow link. Slows file transfers on a fast one. Leave it off if you browse the web through this server's tunnels, or if other people use them.
                </div>
              </div>
              <button
                type="button"
                onClick={() => setNewNode({ ...newNode, compression: !newNode.compression })}
                role="switch"
                aria-label="Compress"
                aria-checked={!!newNode.compression}
                className={`relative shrink-0 w-11 h-6 rounded-full transition-colors ${
                  newNode.compression ? "bg-primary" : "bg-white/10"
                }`}
              >
                <span
                  className={`absolute top-0.5 left-0.5 w-5 h-5 bg-zinc-100 rounded-full shadow transition-transform ${
                    newNode.compression ? "translate-x-5" : "translate-x-0"
                  }`}
                />
              </button>
            </div>

            {/* Terminal only: for devices that allow one channel per connection.
                Applies from the node's next connection. */}
            <div className="flex items-center justify-between gap-3">
              <div className="min-w-0">
                <div className="text-[11px] font-bold text-zinc-300">Terminal only</div>
                <div className="text-[10.5px] text-zinc-500 leading-snug">
                  For network devices and other hosts that allow one channel per connection: opens a plain terminal, with no SFTP browser, live info or Docker.
                </div>
              </div>
              <button
                type="button"
                onClick={() => setNewNode({ ...newNode, terminalOnly: !newNode.terminalOnly })}
                role="switch"
                aria-label="Terminal only"
                aria-checked={!!newNode.terminalOnly}
                className={`relative shrink-0 w-11 h-6 rounded-full transition-colors ${
                  newNode.terminalOnly ? "bg-primary" : "bg-white/10"
                }`}
              >
                <span
                  className={`absolute top-0.5 left-0.5 w-5 h-5 bg-zinc-100 rounded-full shadow transition-transform ${
                    newNode.terminalOnly ? "translate-x-5" : "translate-x-0"
                  }`}
                />
              </button>
            </div>

            <div className="space-y-2.5">
              <div className="flex justify-between items-center">
                <span className="text-[11px] font-bold text-zinc-400">Port forwarding</span>
                <button onClick={() => setNewNode({ ...newNode, tunnels: [...newNode.tunnels, { rid: `t-${Date.now()}-${Math.random().toString(36).slice(2,7)}`, local: "1080", remote: "", type: "D" }] })} className="text-[11px] font-bold text-primary hover:text-primary transition-colors">+ Add</button>
              </div>

              <div className="space-y-2">
                {newNode.tunnels?.map((t: any, idx: number) => (
                  // `rid` is a stable per-row id added on Add. Falling
                  // back to idx for legacy rows that lack it; new rows
                  // always carry rid so deletions / reorders preserve
                  // each input's focus and cursor state.
                  <div key={t.rid ?? idx}>
                    <div className="flex items-center gap-2 p-2 bg-[#1a1a1e] rounded-lg border border-white/5 group transition-all hover:border-primary/30">
                      <select
                        className="bg-transparent text-[11px] font-black outline-none text-primary uppercase tracking-wider cursor-pointer pl-1"
                        value={t.type}
                        onChange={e => updateTunnel(idx, 'type', e.target.value)}
                      >
                        <option value="D" className="bg-[#1a1a1e] text-primary">Dynamic</option>
                        <option value="L" className="bg-[#1a1a1e] text-primary">Local</option>
                        <option value="R" className="bg-[#1a1a1e] text-primary">Remote</option>
                      </select>

                      <div className="h-4 w-px bg-white/10 mx-1" />

                      <input
                        className="flex-1 min-w-0 bg-transparent text-[12px] font-mono outline-none text-zinc-300 placeholder:text-zinc-700"
                        placeholder={
                          t.type === 'D' ? "Port (1080)" :
                          t.type === 'R' ? "Server bind (8080, 0.0.0.0:8080 or 0)" :
                                           "Local (8080 or 0.0.0.0:8080)"
                        }
                        value={t.local}
                        onChange={e => updateTunnel(idx, 'local', e.target.value)}
                      />

                      {t.type !== 'D' && (
                        <>
                          <ArrowLeftRight size={10} className="text-zinc-700 shrink-0 mx-1" />
                          <input
                            className="flex-1 min-w-0 bg-transparent text-[12px] font-mono outline-none text-primary placeholder:text-zinc-700"
                            placeholder={t.type === 'R' ? "Local target host:port" : "Target host:port"}
                            value={t.remote}
                            onChange={e => updateTunnel(idx, 'remote', e.target.value)}
                          />
                        </>
                      )}

                      <button onClick={() => setNewNode({ ...newNode, tunnels: newNode.tunnels.filter((_: any, i: number) => i !== idx) })} className="opacity-100 sm:opacity-0 sm:group-hover:opacity-100 w-6 h-6 flex items-center justify-center text-red-500 hover:bg-red-500/10 rounded transition-all shrink-0">
                        <X size={12} />
                      </button>
                    </div>
                    {listensBeyondLoopback(t.local || "") && (
                      <div className="mt-1 px-2 text-[10.5px] text-amber-300 flex items-start gap-1.5">
                        <AlertTriangle size={11} className="mt-0.5 shrink-0" /> <span>{exposureWarning(t.type)}</span>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>

            {/* Folder mirrors saved on this node — one-way local → remote
                sync. Stored alongside tunnels in the server's profile.
                Live management (start / stop / log) lives in the Mirror
                panel inside an open session. Desktop-only (owner decision):
                hidden on Android, where rows saved on a desktop are kept
                as they are. */}
            {!IS_ANDROID && (
            <div className="space-y-2.5">
              <div className="flex justify-between items-center">
                <span className="text-[11px] font-bold text-zinc-400">Folder mirrors</span>
                <button
                  type="button"
                  onClick={() => setNewNode({
                    ...newNode,
                    mirrors: [...(newNode.mirrors || []), { local: "", remote: "", soft_delete: true, excludes: [], conflict_resolution: "local" }],
                  })}
                  className="text-[11px] font-bold text-primary hover:text-primary transition-colors"
                >+ Add</button>
              </div>
              <div className="space-y-2">
                {(newNode.mirrors || []).map((m: any, idx: number) => (
                  <div key={idx} className="p-2.5 bg-[#1a1a1e] rounded-lg border border-white/5 group space-y-1.5">
                    <div className="flex items-center gap-2">
                      <input
                        className="flex-1 min-w-0 h-7 bg-black/40 rounded px-2 text-[11.5px] font-mono text-zinc-200 border border-white/10 outline-none focus:border-primary/50"
                        placeholder="/local/path"
                        value={m.local}
                        onChange={(e) => {
                          const next = [...newNode.mirrors];
                          next[idx] = { ...next[idx], local: e.target.value };
                          setNewNode({ ...newNode, mirrors: next });
                        }}
                      />
                      <ArrowLeftRight size={10} className="text-zinc-700 shrink-0 mx-1" />
                      <input
                        className="flex-1 min-w-0 h-7 bg-black/40 rounded px-2 text-[11.5px] font-mono text-zinc-200 border border-white/10 outline-none focus:border-primary/50"
                        placeholder="/remote/path"
                        value={m.remote}
                        onChange={(e) => {
                          const next = [...newNode.mirrors];
                          next[idx] = { ...next[idx], remote: e.target.value };
                          setNewNode({ ...newNode, mirrors: next });
                        }}
                      />
                      <button
                        type="button"
                        onClick={() => setNewNode({ ...newNode, mirrors: newNode.mirrors.filter((_: any, i: number) => i !== idx) })}
                        className="opacity-100 sm:opacity-0 sm:group-hover:opacity-100 w-6 h-6 flex items-center justify-center text-red-500 hover:bg-red-500/10 rounded transition-all shrink-0"
                      >
                        <X size={12} />
                      </button>
                    </div>
                    <div className="flex items-center gap-3 pl-1">
                      <label className="flex items-center gap-1.5 text-[10.5px] text-zinc-400 select-none cursor-pointer">
                        <input
                          type="checkbox"
                          checked={m.soft_delete !== false}
                          onChange={(e) => {
                            const next = [...newNode.mirrors];
                            next[idx] = { ...next[idx], soft_delete: e.target.checked };
                            setNewNode({ ...newNode, mirrors: next });
                          }}
                          className="accent-primary"
                        />
                        <span>Soft delete</span>
                      </label>
                      <select
                        value={m.conflict_resolution || "local"}
                        onChange={(e) => {
                          const next = [...newNode.mirrors];
                          next[idx] = { ...next[idx], conflict_resolution: e.target.value };
                          setNewNode({ ...newNode, mirrors: next });
                        }}
                        title="Initial-sync conflict resolution: which side overwrites when a file exists on both with different content. Files missing on one side always copy across."
                        className="h-6 px-1.5 bg-black/30 border border-white/10 rounded text-[10.5px] text-zinc-300 outline-none focus:border-primary/40"
                      >
                        <option value="local">Local wins</option>
                        <option value="remote">Remote wins</option>
                        <option value="newer">Newer wins</option>
                      </select>
                      <input
                        className="flex-1 min-w-0 h-6 bg-transparent rounded px-1 text-[10.5px] font-mono text-zinc-400 placeholder:text-zinc-700 outline-none"
                        placeholder="Excludes: .git, node_modules, *.swp"
                        value={(m.excludes || []).join(", ")}
                        onChange={(e) => {
                          const parts = e.target.value.split(",").map((s) => s.trim()).filter(Boolean);
                          const next = [...newNode.mirrors];
                          next[idx] = { ...next[idx], excludes: parts };
                          setNewNode({ ...newNode, mirrors: next });
                        }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>
            )}
            </>)}

            {/* Autostart toggle — when on, the node opens a session and
                connects automatically right after the user unlocks the
                profile. Useful for the one or two servers you always have
                a shell on. */}
            <div className="flex items-center justify-between gap-3 pt-1">
              <div className="min-w-0">
                <div className="text-[11px] font-bold text-zinc-300">Autostart</div>
                <div className="text-[10.5px] text-zinc-500 leading-snug">
                  {isSerial
                    ? "Open this port automatically when the app launches."
                    : isRdp
                    ? "Connect to this desktop automatically when the app launches."
                    : "Open + connect this node automatically when the app launches."}
                </div>
              </div>
              <button
                type="button"
                onClick={() => setNewNode({ ...newNode, autostart: !newNode.autostart })}
                role="switch"
                aria-checked={!!newNode.autostart}
                className={`relative shrink-0 w-11 h-6 rounded-full transition-colors ${
                  newNode.autostart ? "bg-primary" : "bg-white/10"
                }`}
              >
                <span
                  className={`absolute top-0.5 left-0.5 w-5 h-5 bg-zinc-100 rounded-full shadow transition-transform ${
                    newNode.autostart ? "translate-x-5" : "translate-x-0"
                  }`}
                />
              </button>
            </div>

            {/* Per-node notes — free-form, plain text. Lives on the server
                row (servers.notes column) and never crosses the network. The
                primary use case is small runbooks: which user owns root,
                where the deploy script lives, contact for the box, etc. */}
            <div className="space-y-1.5 pt-1">
              <label className="text-[11px] font-bold text-zinc-400 ml-1 flex items-center gap-2">
                <span>Notes</span>
                <span className="text-[10px] text-zinc-600 font-normal normal-case tracking-normal">
                  Description, runbook, contacts — only for this server.
                </span>
              </label>
              <textarea
                value={newNode.notes || ""}
                onChange={(e) => setNewNode({ ...newNode, notes: e.target.value })}
                placeholder="e.g. Prod web. Reboot windows Sun 04:00 UTC. Deploy via `make ship`. Pager: @ops"
                rows={6}
                className="w-full bg-[#1a1a1e] rounded-lg p-3 text-[12px] text-white border border-white/10 outline-none focus:border-primary/50 focus:bg-[#232328] transition-all shadow-inner font-mono leading-relaxed resize-y"
              />
            </div>

            {/* On-connect commands — auto-typed into the FIRST terminal the
                first time you connect to this server (not on reconnects, not
                on extra shells you open later). One command per line. An RDP
                server has no terminal. */}
            {!isRdp && (
            <div className="space-y-1.5 pt-1">
              <label className="text-[11px] font-bold text-zinc-400 ml-1 flex items-center gap-2">
                <span>Run on connect</span>
                <span className="text-[10px] text-zinc-600 font-normal normal-case tracking-normal">
                  Commands auto-run once on the first terminal. One per line.
                </span>
              </label>
              <textarea
                value={newNode.runOnConnect || ""}
                onChange={(e) => setNewNode({ ...newNode, runOnConnect: e.target.value })}
                placeholder={"e.g.\ncd /var/www\nsource .venv/bin/activate\ntail -f storage/logs/app.log"}
                rows={4}
                spellCheck={false}
                className="w-full bg-[#1a1a1e] rounded-lg p-3 text-[12px] text-white border border-white/10 outline-none focus:border-primary/50 focus:bg-[#232328] transition-all shadow-inner font-mono leading-relaxed resize-y"
              />
            </div>
            )}
          </div>
        </div>

        {/* Footer */}
        <div className="p-6 border-t border-white/5 shrink-0">
          <button onClick={onSave} className="w-full h-10 bg-primary text-black font-bold rounded-lg text-[13px] tracking-tight hover:bg-primary hover:shadow-[0_0_20px_rgba(var(--primary),0.3)] transition-all active:scale-[0.98] flex items-center justify-center gap-2">
            <Cpu size={14} /> {isEditMode ? "Save changes" : "Save server"}
          </button>
        </div>
      </div>

      {/* SSH-config import modal. Portaled to <body> so it overlays the
          Add Server panel cleanly and isn't clipped by the panel's flex
          layout. Click-outside on the backdrop dismisses; the panel itself
          stops propagation so clicks inside don't close it. */}
      {importOpen && createPortal(
        <div
          className="fixed inset-0 z-[10000] bg-black/70 backdrop-blur-sm flex items-center justify-center p-4"
          onClick={closeImportModal}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="ssh-import-title"
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-[520px] max-h-[80vh] flex flex-col bg-[#121214] border border-white/10 rounded-xl shadow-2xl animate-in zoom-in-95 fade-in duration-150"
          >
            {/* Modal header */}
            <div className="flex items-center justify-between p-4 border-b border-white/5 shrink-0">
              <div className="flex items-center gap-2">
                <Download size={14} className="text-primary" />
                <h3 id="ssh-import-title" className="text-[12px] font-black uppercase tracking-widest text-zinc-100">
                  Import hosts
                </h3>
              </div>
              <button
                onClick={closeImportModal}
                disabled={importBusy}
                className="w-7 h-7 flex items-center justify-center text-zinc-500 hover:text-white bg-white/[0.04] border border-white/10 hover:bg-white/10 rounded-lg transition-all disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <X size={12} />
              </button>
            </div>

            {/* Source selector — two ways to feed hosts in:
                    ssh    → parse the local OpenSSH config (desktop only)
                    paste  → drop text from PuTTY, MobaXterm, or a JSON
                             export; Rust auto-detects the format so the
                             user doesn't need to say which client it came
                             from.
                Android shows no selector: it has only the paste source. */}
            {!IS_ANDROID && (
            <div className="px-4 py-2 border-b border-white/5 flex items-center gap-1 shrink-0">
              <button
                onClick={() => switchImportSource("ssh")}
                disabled={importBusy}
                className={`h-7 px-3 rounded-lg text-[10.5px] font-bold uppercase tracking-wider transition-all ${
                  importSource === "ssh"
                    ? "bg-primary/10 text-primary border border-primary/30"
                    : "text-zinc-400 border border-white/5 hover:text-white hover:bg-white/[0.04]"
                }`}
              >
                From ~/.ssh/config
              </button>
              <button
                onClick={() => switchImportSource("paste")}
                disabled={importBusy}
                className={`h-7 px-3 rounded-lg text-[10.5px] font-bold uppercase tracking-wider transition-all ${
                  importSource === "paste"
                    ? "bg-primary/10 text-primary border border-primary/30"
                    : "text-zinc-400 border border-white/5 hover:text-white hover:bg-white/[0.04]"
                }`}
              >
                Paste PuTTY / MobaXterm / JSON
              </button>
            </div>
            )}

            {/* Body — one of loading / error / empty / list. */}
            <div className="flex-1 overflow-y-auto custom-scrollbar p-3">
              {importSource === "paste" && importHosts.length === 0 && !importLoading && (
                <div className="space-y-2 mb-2">
                  <div className="text-[11px] text-zinc-400 leading-relaxed px-1">
                    Paste an export from another SSH client. Recognised sources:
                    <ul className="mt-1.5 ml-4 list-disc space-y-0.5 text-zinc-500 text-[10.5px]">
                      <li><b className="text-zinc-300">PuTTY</b> — export via <code className="text-zinc-300">regedit /e ... HKCU\Software\SimonTatham\PuTTY\Sessions</code>, open the .reg file, paste its contents.</li>
                      <li><b className="text-zinc-300">MobaXterm</b> — Export sessions → open <code className="text-zinc-300">.mxtsessions</code>, paste.</li>
                      <li><b className="text-zinc-300">JSON</b> — an array of <code className="text-zinc-300">{`{name,host,port,user}`}</code> or Termius-style <code className="text-zinc-300">{`{label,address,port,username}`}</code>.</li>
                    </ul>
                  </div>
                  <textarea
                    value={importPasteText}
                    onChange={(e) => setImportPasteText(e.target.value)}
                    placeholder={`Paste your export here…\n\nExample JSON:\n[\n  {"name":"prod-web","host":"1.2.3.4","port":22,"user":"root"},\n  {"name":"db","host":"10.0.0.5","user":"admin"}\n]`}
                    rows={10}
                    className="w-full bg-black/40 border border-white/10 rounded-lg p-3 text-[11px] font-mono text-zinc-200 placeholder:text-zinc-600 focus:border-primary/40 focus:outline-none resize-none custom-scrollbar"
                  />
                  <div className="flex justify-end">
                    <button
                      onClick={parsePastedImport}
                      disabled={!importPasteText.trim()}
                      className="h-8 px-3 rounded-lg text-[11px] font-bold uppercase tracking-wider bg-primary/10 text-primary border border-primary/30 hover:bg-primary/20 disabled:opacity-40 disabled:cursor-not-allowed transition-all"
                    >
                      Parse pasted text
                    </button>
                  </div>
                </div>
              )}

              {importLoading && (
                <div className="p-6 text-center text-[12px] text-zinc-400">
                  {importSource === "ssh" ? "Reading ~/.ssh/config…" : "Parsing pasted text…"}
                </div>
              )}

              {!importLoading && importError && importHosts.length === 0 && (
                <div className="m-2 p-3 bg-red-500/10 border border-red-500/20 rounded-lg text-red-400 text-[12px] font-mono whitespace-pre-wrap break-words">
                  {importError}
                </div>
              )}

              {!importLoading && !importError && importSource === "ssh" && importHosts.length === 0 && (
                <div className="p-6 text-center text-[12px] text-zinc-500">
                  No importable hosts found in ~/.ssh/config.
                </div>
              )}

              {!importLoading && importHosts.length > 0 && (
                <>
                  {/* Sticky select-all row so users can bulk-toggle a long
                      list without scrolling back up. */}
                  <div className="sticky top-0 z-10 -mx-3 -mt-3 mb-2 px-4 py-2 bg-[#121214] border-b border-white/5 flex items-center justify-between">
                    <button
                      onClick={toggleSelectAll}
                      className="flex items-center gap-2 text-[11px] font-bold text-zinc-300 hover:text-white transition-colors"
                    >
                      {importSelected.size === importHosts.length
                        ? <CheckSquare size={13} className="text-primary" />
                        : <Square size={13} className="text-zinc-500" />}
                      <span>Select all ({importHosts.length})</span>
                    </button>
                    <span className="text-[11px] text-zinc-500 font-mono">
                      {importSelected.size} selected
                    </span>
                  </div>

                  <div className="space-y-1.5">
                    {importHosts.map((h) => {
                      const isSel = importSelected.has(h.host_alias);
                      return (
                        <label
                          key={h.host_alias}
                          className={`flex items-start gap-3 p-2.5 rounded-lg border cursor-pointer transition-all ${
                            isSel
                              ? "bg-primary/10 border-primary/40"
                              : "bg-[#1a1a1e] border-white/5 hover:border-white/20"
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={isSel}
                            onChange={() => toggleOne(h.host_alias)}
                            className="mt-0.5 accent-primary shrink-0"
                          />
                          <div className="flex-1 min-w-0">
                            <div className="text-[12.5px] font-bold text-white truncate">
                              {h.host_alias}
                            </div>
                            <div className="text-[11px] font-mono text-zinc-400 truncate">
                              {h.user ? `${h.user}@` : ""}{h.hostname}:{h.port}
                            </div>
                            {(h.identity_file || h.proxy_jump) && (
                              <div className="mt-0.5 text-[10.5px] text-zinc-600 truncate">
                                {h.identity_file && <span className="mr-2">key: {h.identity_file}</span>}
                                {h.proxy_jump && <span>jump: {h.proxy_jump}</span>}
                              </div>
                            )}
                          </div>
                        </label>
                      );
                    })}
                  </div>

                  {importError && importHosts.length > 0 && (
                    <div className="mt-3 p-2 bg-red-500/10 border border-red-500/20 rounded-lg text-red-400 text-[11px] font-mono">
                      {importError}
                    </div>
                  )}
                </>
              )}
            </div>

            {/* Modal footer */}
            <div className="p-3 border-t border-white/5 shrink-0 flex items-center justify-end gap-2">
              <button
                onClick={closeImportModal}
                disabled={importBusy}
                className="px-3 h-8 rounded-lg text-[11px] font-bold uppercase tracking-wider bg-white/[0.04] border border-white/10 text-zinc-300 hover:bg-white/[0.08] hover:text-white disabled:opacity-40 disabled:cursor-not-allowed"
              >
                Cancel
              </button>
              <button
                onClick={importSelectedHosts}
                disabled={importBusy || importSelected.size === 0 || importLoading}
                className="px-3 h-8 rounded-lg text-[11px] font-bold uppercase tracking-wider bg-primary/15 border border-primary/40 text-primary hover:bg-primary/25 disabled:opacity-40 disabled:cursor-not-allowed flex items-center gap-1.5"
              >
                <Download size={11} />
                {importBusy ? "Importing…" : `Import ${importSelected.size} selected`}
              </button>
            </div>
          </div>
        </div>,
        document.body
      )}
    </div>
  );
};

export default AddNodePanel;