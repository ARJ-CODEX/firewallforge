'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('firewallForge', {
  overview: () => ipcRenderer.invoke('ff:overview'),
  statusWithAdmin: () => ipcRenderer.invoke('ff:status-admin'),
  planCreate: request => ipcRenderer.invoke('ff:plan-create', { request }),
  planCancel: planId => ipcRenderer.invoke('ff:plan-cancel', { planId }),
  planExecute: planId => ipcRenderer.invoke('ff:plan-execute', { planId }),
  exportReport: () => ipcRenderer.invoke('ff:export-report'),
  openExternal: url => ipcRenderer.invoke('ff:open-external', { url }),
});
