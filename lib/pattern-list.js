/**
 * pattern-list.js — compile a config key's regex list, once, for every path
 * that reads it.
 *
 * Why this is its own module: `blocked`, `blockDomainsByUrl`,
 * `ignoreDomainsByUrl` and `filterRegex` are read by the live scan (nwss.js)
 * AND by the capture path (lib/har.js, reached from nwss.js --har and
 * scripts/har-rules.js). The compiler lived in nwss.js, which lib/har.js
 * cannot require -- nwss.js is the CLI entry point, so requiring it would run
 * a scan. So the capture path grew its own interpretation of the same keys,
 * and `blocked` ended up meaning two different things:
 *
 *   live    (nwss.js)  regex tested against the FULL REQUEST URL
 *   capture (har.js)   the hostname matched against a domain LIST
 *
 * Measured on one 3-request HAR, same config each time: `bait.example` was
 * blocked on both paths, while `https:\/\/bait\.example\/ad\/banner\.js` --
 * the form the docs recommend for an anti-adblock bait, and a perfectly good
 * regex -- skipped 0 requests in the capture path and was emitted as a rule
 * for the bait itself. Same for any entry with alternation, a character class
 * or an anchor. Only a bare hostname behaved identically, which is why this
 * survived: bare hostnames are what the configs in the tree happen to hold.
 *
 * One compiler, one meaning. A second copy is how the first divergence
 * happened, so adding one is not the fix.
 */

const { formatLogMessage } = require('./colorize');

/**
 * Compile a list of regex pattern strings, WARNING loudly on any that fail
 * compilation instead of:
 *   (a) silently dropping them (old ignoreDomainsByUrl/blockDomainsByUrl
 *       behavior) -- made debugging "why isn't my pattern matching?"
 *       miserable, and
 *   (b) hard-throwing at module load (old `blocked` behavior) -- one bad
 *       pattern would kill the whole scan startup.
 *
 * Returns the array of successfully compiled regexes. Failed patterns are
 * skipped with a single warn line per failure naming the config key + the
 * source string + the regex error -- enough to find and fix without
 * grepping through diff history.
 *
 * @param {string} configKey - name of the config key, for warn context
 * @param {string[]} patterns - raw regex source strings
 * @param {(p:string)=>RegExp} [compile] - compile fn (defaults to new RegExp)
 * @returns {RegExp[]}
 */
function compilePatternList(configKey, patterns, compile = (p) => new RegExp(p)) {
  // A bare string is one pattern. Without this a string silently produced zero
  // patterns -- the feature looked configured and did nothing. Covers the GLOBAL
  // `blocked` list too, which normalizeSiteConfig() never touches since it only
  // walks per-site config.
  //
  // An EMPTY string must NOT become [''], the way the same guard in
  // STRING_TO_ARRAY_FIELDS is careful about: new RegExp('') is /(?:)/, which
  // matches every URL, so coercing it would turn an obviously-empty setting into
  // block-everything. Empty means no patterns.
  if (typeof patterns === 'string') patterns = patterns.length > 0 ? [patterns] : [];
  if (!Array.isArray(patterns)) return [];
  const out = [];
  for (const p of patterns) {
    try {
      out.push(compile(p));
    } catch (err) {
      console.warn(formatLogMessage('warn', `[config] ${configKey} pattern dropped (compile error): ${JSON.stringify(p)} -- ${err.message}`));
    }
  }
  return out;
}

/**
 * Compile one pattern, stripping a surrounding /.../ wrapper first.
 *
 * nwss.js's getCompiledRegex() strips the wrapper before compiling, so
 * "/script\/x/" there means the regex script\/x. Without the same strip, the
 * identical config compiled to \/script\/x\/ on the capture path -- a pattern
 * requiring a literal leading slash AND a slash after the anchor, so it
 * matches nothing and the site silently produces no rules.
 *
 * @param {string} pattern - raw pattern, optionally /wrapped/
 * @returns {RegExp}
 */
const compileSitePattern = p => new RegExp(String(p).replace(/^\/(.*)\/$/, '$1'));

/**
 * Coerce a config value to a pattern ARRAY, the same way compilePatternList
 * does internally.
 *
 * For callers that must MERGE two pattern lists before compiling: spreading a
 * value that turns out to be a bare string shatters it into single characters,
 * and a lone '.' compiled as a regex matches every url. Measured through
 * `nwss.js --har` with a global `blocked: "ads\.invalid"`: the 12 characters
 * became 12 patterns, every request was skipped as blocked, and the run
 * produced zero rules. compilePatternList's own string guard cannot save a
 * caller that destroys the string before handing it over, so the coercion has
 * to be available separately.
 *
 * An empty string yields NO patterns, for the same reason it does there:
 * new RegExp('') is /(?:)/, which matches everything.
 *
 * @param {string|string[]|undefined} value - raw config value
 * @returns {string[]} patterns, safe to spread
 */
function toPatternArray(value) {
  if (typeof value === 'string') return value.length > 0 ? [value] : [];
  return Array.isArray(value) ? value : [];
}

module.exports = { compilePatternList, compileSitePattern, toPatternArray };
