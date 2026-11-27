'use strict';
module.exports = {
  prefix: 'zovoTauriview',
  triesKey: 'zovoTauriview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditDesktopConfig', title: 'Audit desktop app security', command: 'zovoTauriview.auditDesktopConfig' },
    { id: 'diffDesktopConfigs', title: 'Compare two desktop configs', command: 'zovoTauriview.diffDesktopConfigs' },
    { id: 'exportDesktopInventory', title: 'Export desktop config inventory', command: 'zovoTauriview.exportDesktopInventory' },
  ],
};
