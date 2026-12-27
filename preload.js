'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('firewallForge', {
  reportExitState: state => { ipcRenderer.invoke('back-law:state', state).catch(() => {}); },
  overview: () => ipcRenderer.invoke('ff:overview'),
  statusWithAdmin: () => ipcRenderer.invoke('ff:status-admin'),
  planCreate: request => ipcRenderer.invoke('ff:plan-create', { request }),
  planCancel: planId => ipcRenderer.invoke('ff:plan-cancel', { planId }),
  planExecute: planId => ipcRenderer.invoke('ff:plan-execute', { planId }),
  exportReport: () => ipcRenderer.invoke('ff:export-report'),
  backupExport: () => ipcRenderer.invoke('ff:backup-export'),
  backupImport: () => ipcRenderer.invoke('ff:backup-import'),
  logRead: admin => ipcRenderer.invoke('ff:log-read', { admin: admin === true }),
  profilesList: () => ipcRenderer.invoke('ff:profiles-list'),
  profilesSave: name => ipcRenderer.invoke('ff:profiles-save', { name }),
  profilesDelete: name => ipcRenderer.invoke('ff:profiles-delete', { name }),
  openExternal: url => ipcRenderer.invoke('ff:open-external', { url }),
});
