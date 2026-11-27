'use strict';
module.exports = {
  prefix: 'zovoCopinsp',
  triesKey: 'zovoCopinsp.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditPrompts', title: 'Audit AI instructions and token budget', command: 'zovoCopinsp.auditPrompts' },
    { id: 'diffInstructions', title: 'Compare two instruction or prompt files', command: 'zovoCopinsp.diffInstructions' },
    { id: 'exportTeamSpec', title: 'Export normalized AI instructions spec', command: 'zovoCopinsp.exportTeamSpec' },
  ],
};
