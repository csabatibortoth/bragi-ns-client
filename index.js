'use strict';

const Lookup = require('./src/Lookup');

const {BOGUS, INSECURE} = require('./src/dnssec/errors');

/**
 * Makes a `lookup` function with its own cache and settings.
 *
 * @param {Object} [options] - see the `Lookup` constructor
 * @returns {Function}
 */
const createLookup = options => {
    const instance = new Lookup(options);

    return instance.run.bind(instance);
};

const lookup = createLookup();

// The types by name; any other one as a number or as TYPE<number> (RFC 3597)
const TYPES = {
    A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33, NAPTR: 35, DNAME: 39, DS: 43, SSHFP: 44,
    DNSKEY: 48, TLSA: 52, CDS: 59, CDNSKEY: 60, SVCB: 64, HTTPS: 65, CAA: 257
};

const typeCode = type => {
    const numbered = /^TYPE\d+$/i.test(type) ? Number(type.slice(4)) : NaN;
    const code     = typeof type === 'number' ? type : TYPES[String(type).toUpperCase()] ?? numbered;

    if (!Number.isInteger(code) || code < 1 || code > 65535) {
        throw new Error(`unknown record type ${type}`);
    }

    return code;
};

/**
 * A resolver for the records of any type, with DNSSEC: what `createLookup` does for addresses, for MX, TXT, SRV, CAA...
 * The answer is `{records: [{type, ttl, rdata, data}], ttl, secure}`; `rdata` is the canonical form (a Buffer), `data`
 * the parsed data of the common types (undefined for the others). It fails like `createLookup` does: with
 * `EDNSSEC_BOGUS`, `EDNSSEC_INSECURE` (with `requireSecure`), `ENOTFOUND` and `ENODATA`, the proof of both validated.
 *
 * @param {Object} [options] - `dnssec` (`'validate'` by default, or `'trust-ad'`), `requireSecure`, `servers`,
 *     `timeout`, `tries`
 * @returns {{resolve: function(string, (string|number)): Promise<Object>}}
 */
const createResolver = ({dnssec = 'validate', ...options} = {}) => {
    const SecureResolver = require('./src/dnssec/SecureResolver');
    const resolver       = new SecureResolver({...options, mode: dnssec === true ? 'validate' : dnssec});

    return {resolve: async (name, type) => resolver.resolve(name, typeCode(type))};
};

module.exports = {
    lookup,
    createLookup,
    createResolver,
    DNSSEC_BOGUS:    BOGUS,
    DNSSEC_INSECURE: INSECURE
};
