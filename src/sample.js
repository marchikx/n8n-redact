/*! A made-up workflow for the "Try with a sample" button. Every key, address and number here is invented.
    Key-shaped strings are put together from parts at run time so no scanner mistakes this file for a leak. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.N8nSample = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  function build() {
    var stripe = ['sk', 'live', 'q9Zf3KpLw82XhTb7NcVd4RjY'].join('_');
    var queryKey = 'Zk3VdXq9LtZ4bNc8WdY3pHj6SfA1';
    var slack = ['https://hooks.slack.com/services', 'T0K2M9XV4', 'B7L3ZP8NCQ', 'q9Zf3KpLw82XhTb7NcVd4RjY'].join('/');
    var hookId = 'f3a1c2d4-5b6e-4f70-8a91-b2c3d4e5f607';
    var wf = {
      name: 'Orders to billing and Google Sheets',
      nodes: [
        { parameters: { httpMethod: 'POST', path: hookId, responseMode: 'onReceived', options: {} }, id: '3d1f0c52-6a47-4a35-9c7e-0a2f1c5b8e11', name: 'New order', type: 'n8n-nodes-base.webhook', typeVersion: 2, position: [0, 0], webhookId: hookId },
        {
          parameters: {
            assignments: { assignments: [
              { id: 'a1', name: 'customerEmail', value: 'maria.lopez@northwind-supplies.com', type: 'string' },
              { id: 'a2', name: 'phone', value: '+34 612 345 678', type: 'string' },
              { id: 'a3', name: 'plan', value: 'starter', type: 'string' },
            ] },
            options: {},
          },
          id: '5e0b3c75-2d96-4f10-b8c4-7a2e3d9f0b51', name: 'Customer', type: 'n8n-nodes-base.set', typeVersion: 3.4, position: [220, 0],
        },
        {
          parameters: {
            method: 'POST',
            url: 'https://billing.example-api.com/v2/invoices?api_key=' + queryKey + '&currency=eur',
            sendHeaders: true,
            headerParameters: { parameters: [
              { name: 'Authorization', value: 'Bearer ' + stripe },
              { name: 'Content-Type', value: 'application/json' },
            ] },
            sendBody: true, specifyBody: 'json',
            jsonBody: '={{ JSON.stringify({ customer: $json.customerEmail }) }}',
            options: {},
          },
          id: '6f1c4d86-3ea7-4021-89d5-8b3f4eaf1c62', name: 'Create invoice', type: 'n8n-nodes-base.httpRequest', typeVersion: 4.2, position: [440, 0],
          credentials: { httpHeaderAuth: { id: 'Kq7ZxT3mV9pLw2Rb', name: 'Billing API header auth' } },
        },
        {
          parameters: {
            operation: 'append',
            documentId: { __rl: true, value: '1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgvE2upms', mode: 'list', cachedResultName: 'Northwind customers 2026', cachedResultUrl: 'https://docs.google.com/spreadsheets/d/1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgvE2upms/edit' },
            sheetName: { __rl: true, value: 'gid=0', mode: 'list', cachedResultName: 'Orders' },
            options: {},
          },
          id: '7a2d5e97-4fb8-4132-9ae6-9c4a5fb02d73', name: 'Add row', type: 'n8n-nodes-base.googleSheets', typeVersion: 4.5, position: [660, 0],
          credentials: { googleSheetsOAuth2Api: { id: 'Hd5YjEq9ZfK3pLwA', name: 'Google Sheets (northwind)' } },
        },
        {
          parameters: { jsCode: "// notify the team\nconst hook = '" + slack + "';\nconst adminPassword = 'Tr0ub4dor&3x!9';\nreturn $input.all();" },
          id: '8b3e6fa8-50c9-4243-8bf7-ad5b60c13e84', name: 'Notify', type: 'n8n-nodes-base.code', typeVersion: 2, position: [880, 0],
        },
      ],
      connections: {
        'New order': { main: [[{ node: 'Customer', type: 'main', index: 0 }]] },
        Customer: { main: [[{ node: 'Create invoice', type: 'main', index: 0 }]] },
        'Create invoice': { main: [[{ node: 'Add row', type: 'main', index: 0 }]] },
        'Add row': { main: [[{ node: 'Notify', type: 'main', index: 0 }]] },
      },
      pinData: {
        'New order': [{ json: { headers: { host: 'acme-ops.app.n8n.cloud' }, body: { name: 'Maria Lopez', email: 'maria.lopez@northwind-supplies.com', total: 129 } } }],
      },
      settings: { executionOrder: 'v1', errorWorkflow: 'Mw3NcHd5YjEq9ZfK' },
      id: 'Zq8LmP3xV7kRw2Tb',
      meta: { instanceId: '3f6d1b9a7c2e5f48a0b1c2d3e4f5061728394a5b6c7d8e9f0a1b2c3d4e5f6a7b' },
    };
    return JSON.stringify(wf, null, 2);
  }

  return { build: build };
});
