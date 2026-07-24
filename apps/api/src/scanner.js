const parser = require('@babel/parser');

const RULES = {
  SECRET: 'L1-SECRET',
  SQL_INJECTION: 'L1-SQL-INJECTION',
  INPUT_VALIDATION: 'L1-INPUT-VALIDATION',
  OPEN_ROUTE: 'L1-OPEN-DEBUG-ROUTE',
  IDOR: 'L1-IDOR',
  CORS: 'L1-CORS-WILDCARD',
  SERVICE_ROLE: 'L1-SERVICE-ROLE'
};

const credentialName = /(key|secret|token|password|passwd|credential|private)/i;
const authName = /(user|auth|session|account|owner|current)/i;
const placeholder = /^(your[-_ ]?|test[-_ ]?|example[-_ ]?|dummy|changeme|replace|xxx|<|\$\{|process\.env)/i;
const keyLike = /(?:sk|pk|rk|api|key|token|secret)[-_]?[A-Za-z0-9_-]{12,}|eyJ[A-Za-z0-9_-]{20,}|[A-Fa-f0-9]{32,}/i;
const routeName = /^(get|post|put|patch|delete|options|head|use)$/;
const queryName = /^(query|execute|raw|run|exec)$/i;

function walk(node, visit, parent = null) {
  if (!node || typeof node !== 'object') return;
  if (node.type) visit(node, parent);
  for (const [key, value] of Object.entries(node)) {
    if (key === 'loc' || key === 'start' || key === 'end' || key === 'tokens' || key === 'comments') continue;
    if (Array.isArray(value)) value.forEach((child) => walk(child, visit, node));
    else if (value && typeof value === 'object') walk(value, visit, node);
  }
}

function line(node) { return node.loc?.start.line || 1; }
function text(node) {
  if (node?.type === 'StringLiteral') return node.value;
  if (node?.type === 'Literal') return node.value;
  return null;
}
function propertyName(node) {
  if (!node) return '';
  return node.type === 'Identifier' ? node.name : String(text(node) || '');
}
function memberPath(node) {
  if (!node) return '';
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'ThisExpression') return 'this';
  if (node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression') {
    const right = node.computed ? text(node.property) : propertyName(node.property);
    return `${memberPath(node.object)}.${right || '*'}`;
  }
  return '';
}
function isRequestInput(node) {
  const path = memberPath(node);
  return /^req\.(body|query|params|headers)\./.test(path) || /^request\.(body|query|params|headers)\./.test(path);
}
function isAuthPath(node) {
  const path = memberPath(node);
  return /(?:req|request)\.(user|auth|session)\.(id|userId|uid)/i.test(path) || /session\.user\.(id|userId)/i.test(path);
}
function hasAuthComparison(fn, resourcePath) {
  let found = false;
  walk(fn.body, (node) => {
    if (found || !['BinaryExpression', 'LogicalExpression'].includes(node.type)) return;
    const left = memberPath(node.left);
    const right = memberPath(node.right);
    if ((left === resourcePath && isAuthPath(node.right)) || (right === resourcePath && isAuthPath(node.left))) found = true;
  });
  return found;
}
function hasAnyAuthComparison(fn) {
  let found = false;
  walk(fn.body, (node) => {
    if (found || !['BinaryExpression', 'LogicalExpression'].includes(node.type)) return;
    if (isAuthPath(node.left) || isAuthPath(node.right)) found = true;
  });
  return found;
}
function isValidationCheck(fn, inputPath) {
  let found = false;
  walk(fn.body, (node) => {
    if (found) return;
    const source = node.type === 'CallExpression' ? memberPath(node.callee) : '';
    const condition = node.type === 'IfStatement' || node.type === 'ConditionalExpression' || node.type === 'LogicalExpression';
    let containsInput = false;
    walk(node, (child) => {
      if ((child.type === 'MemberExpression' || child.type === 'OptionalMemberExpression') && memberPath(child) === inputPath) containsInput = true;
    });
    if (condition && containsInput) found = true;
    if (/(validate|sanitize|parse|schema|safeParse|zod|joi|yup)/i.test(source) && containsInput) found = true;
  });
  return found;
}
function finding(ruleId, file, node, description, severity = 'medium') {
  return { ruleId, file, line: line(node), description, severity };
}

function scanSource(source, file = 'snippet.js') {
  const findings = [];
  const advisories = [];
  const serviceRoleBindings = new Set();
  let ast;
  try {
    ast = parser.parse(source, { sourceType: 'unambiguous', errorRecovery: false, plugins: ['typescript', 'jsx'] });
  } catch (error) {
    return { findings: [], advisories: [], errors: [{ file, message: `Could not read this file: ${error.message}`, line: error.loc?.line || 1 }] };
  }

  const routeHandlers = [];
  let supabaseImport = false;
  let supabaseClientCall = false;
  walk(ast, (node) => {
    if (node.type === 'ImportDeclaration' && /@supabase\/supabase-js/i.test(text(node.source) || '')) {
      supabaseImport = true;
    }
    if (node.type === 'CallExpression' && memberPath(node.callee) === 'require' && /@supabase\/supabase-js/i.test(text(node.arguments[0]) || '')) {
      supabaseImport = true;
    }
    if (node.type === 'CallExpression') {
      const callee = memberPath(node.callee);
      const method = callee.split('.').pop();
      if (method === 'createClient' && node.arguments.some((argument) => {
        const value = text(argument);
        return /supabase\.(co|in)/i.test(value || '') || (argument.type === 'Identifier' && /supabase/i.test(argument.name));
      })) {
        supabaseClientCall = true;
      }
      if (routeName.test(method) && node.arguments.length >= 2 && text(node.arguments[0])) {
        const handlers = node.arguments.slice(1).filter((arg) => ['FunctionExpression', 'ArrowFunctionExpression'].includes(arg.type));
        handlers.forEach((handler) => routeHandlers.push({ route: text(node.arguments[0]), handler, node }));
      }
      if (queryName.test(method) || /\.query$/i.test(callee)) {
        const argument = node.arguments[0];
        if (argument?.type === 'TemplateLiteral' && argument.expressions.length) {
          findings.push(finding(RULES.SQL_INJECTION, file, argument, 'Data is being mixed directly into a database query. Use query parameters instead.', 'high'));
        } else if (argument?.type === 'BinaryExpression' && argument.operator === '+') {
          findings.push(finding(RULES.SQL_INJECTION, file, argument, 'Data is being joined directly into a database query. Use query parameters instead.', 'high'));
        }
      }
      if (/^(cors)$/i.test(method) && node.arguments[0]?.type === 'ObjectExpression') {
        const origin = node.arguments[0].properties.find((prop) => propertyName(prop.key) === 'origin');
        if (origin && text(origin.value) === '*') findings.push(finding(RULES.CORS, file, origin, 'This allows any website to call the server. Restrict which origins are allowed.', 'medium'));
      }
    }
    if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier' && node.init?.type === 'CallExpression' && /createClient$/i.test(memberPath(node.init.callee)) && node.init.arguments.some((argument) => argument.type === 'Identifier' && serviceRoleBindings.has(argument.name))) {
      serviceRoleBindings.add(node.id.name);
    }
    if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier' && node.init?.type === 'StringLiteral' && credentialName.test(node.id.name)) {
      const value = node.init.value;
      if (!placeholder.test(value) && (keyLike.test(value) || value.length >= 16)) {
        const serviceRole = /service_role|service-role|supabase.*service/i.test(value) || /service.?role/i.test(node.id.name);
        if (serviceRole) serviceRoleBindings.add(node.id.name);
        findings.push(finding(serviceRole ? RULES.SERVICE_ROLE : RULES.SECRET, file, node, serviceRole ? 'A high-power service key is hardcoded here. It can bypass database protections, so keep it out of code and behind authorization.' : 'A credential-like value is hardcoded here. Keep secrets in environment configuration instead.', serviceRole ? 'critical' : 'high'));
      }
    }
    if (node.type === 'CallExpression' && /setHeader$/i.test(memberPath(node.callee)) && text(node.arguments[1]) === '*') {
      findings.push(finding(RULES.CORS, file, node, 'This allows any website to call the server. Restrict which origins are allowed.', 'medium'));
    }
  });

  for (const { route, handler, node } of routeHandlers) {
    if (/\/(debug|admin|diagnostic|health-debug)(?:\/|$)/i.test(route)) {
      findings.push(finding(RULES.OPEN_ROUTE, file, node, `This ${route} route is openly exposed and looks like a debug or admin endpoint. Protect it or remove it in production.`, 'high'));
    }
    const handlerText = source.slice(handler.start, handler.end);
    if (/process\.env|\.from\(|\.select\(|dump|table/i.test(handlerText) && /\/(debug|admin|diagnostic)/i.test(route)) {
      findings.push(finding(RULES.OPEN_ROUTE, file, handler, `The ${route} route exposes configuration or stored data without a visible guard.`, 'high'));
    }
    const inputs = [];
    walk(handler.body, (child) => {
      if ((child.type === 'MemberExpression' || child.type === 'OptionalMemberExpression') && isRequestInput(child)) inputs.push({ path: memberPath(child), node: child });
    });
    for (const input of inputs) {
      if (!isValidationCheck(handler, input.path)) {
        findings.push(finding(RULES.INPUT_VALIDATION, file, input.node, 'A value from the request is used without a visible validation check first.', 'medium'));
        break;
      }
    }
    const resources = [];
    walk(handler.body, (child) => {
      if ((child.type === 'MemberExpression' || child.type === 'OptionalMemberExpression') && /^(req|request)\.params\./.test(memberPath(child))) resources.push({ path: memberPath(child), node: child });
    });
    for (const resource of resources) {
      let used = false;
      walk(handler.body, (child) => {
        if (child.type === 'CallExpression' && (queryName.test(memberPath(child.callee)) || /\.(query|select|from|eq|where)$/i.test(memberPath(child.callee))) && JSON.stringify(child).includes(resource.path.split('.').pop())) used = true;
      });
      if (used && !hasAuthComparison(handler, resource.path)) {
        findings.push(finding(RULES.IDOR, file, resource.node, 'This resource ID is used without checking that it belongs to the signed-in user. A login check alone is not enough.', 'high'));
        break;
      }
    }
    const usesServiceRole = [...serviceRoleBindings].some((binding) => new RegExp(`\\b${binding}\\b`).test(handlerText)) || handlerText.includes('service_role');
    if (usesServiceRole && !hasAnyAuthComparison(handler)) {
      findings.push(finding(RULES.SERVICE_ROLE, file, handler, 'This handler uses a high-power service key without checking who is signed in. It can bypass database protections.', 'critical'));
    }
  }
  if (supabaseImport || supabaseClientCall) advisories.push({ type: 'guidance', label: 'worth checking yourself', message: "This code appears to connect to Supabase. Check Supabase Security Advisor or run SELECT * FROM pg_policies WHERE qual = 'true'; RLS lives in the database and is not a confirmed code finding." });
  return { findings, advisories, errors: [] };
}

function scanFiles(files) {
  return files.reduce((result, file) => {
    const scanned = scanSource(file.content || '', file.path || 'snippet.js');
    result.findings.push(...scanned.findings);
    result.advisories.push(...scanned.advisories);
    result.errors.push(...scanned.errors);
    return result;
  }, { findings: [], advisories: [], errors: [] });
}

module.exports = { RULES, scanSource, scanFiles };