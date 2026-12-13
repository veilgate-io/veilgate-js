// Path patterns shared by the client (`only`) and the servers (`protectedPaths`).
//   '/auth/**'  the path /auth and everything below it
//   '/users/*/card'  '*' is exactly one path segment
const escape = (literal) => literal.replace(/[.+?^${}()|[\]\\]/g, '\\$&');

export function glob(pattern) {
  let tail = '';
  if (pattern.endsWith('/**')) { pattern = pattern.slice(0, -3); tail = '(?:/.*)?'; }
  return new RegExp('^' + pattern.split('**').map((part) => part.split('*').map(escape).join('[^/]*')).join('.*') + tail + '$');
}

/** (patterns) => (path) => boolean. The query string is ignored. */
export function pathMatcher(patterns) {
  const compiled = (patterns || []).map(glob);
  return (path) => { const p = String(path).split('?')[0]; return compiled.some((re) => re.test(p)); };
}
