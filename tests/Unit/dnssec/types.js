'use strict';

const {assert} = require('chai');

const SecureResolver                  = require('../../../src/dnssec/SecureResolver');
const {TYPE, decodeMessage}           = require('../../../src/dnssec/wire');
const {BOGUS}                         = require('../../../src/dnssec/errors');
const {createResolver}                = require('../../../index');
const {createWorld}                   = require('../../dnssecWorld');

const u16  = value => Buffer.from([value >> 8, value & 255]);
const text = value => Buffer.from(value);
const lbl  = value => Buffer.concat([Buffer.from([value.length]), Buffer.from(value)]);
const ptr  = pointer => Buffer.from([0xc0, pointer]);
const name = (...labels) => Buffer.concat([...labels.map(lbl), Buffer.from([0])]);

// A response with one answer whose data holds names that are compressed (pointers to the question name)
function compressed(type, rdataFor) {
    const question = Buffer.concat([name('example', 'test'), u16(type), u16(1)]);
    const header   = Buffer.concat([u16(1), u16(0x8180), u16(1), u16(1), u16(0), u16(0)]);
    const data     = rdataFor(12);
    const answer   = Buffer.concat([ptr(12), u16(type), u16(1), Buffer.from([0, 0, 1, 0]), u16(data.length), data]);

    return Buffer.concat([header, question, answer]);
}

describe('Unit: records of any type', () => {
    describe('wire: the data of the common types', () => {
        it('MX: the name is decompressed and in lowercase in the canonical form', () => {
            // preference 10, "Mail" and a pointer to example.test
            const message  = compressed(TYPE.MX, pointer => Buffer.concat([u16(10), lbl('MaIl'), ptr(pointer)]));
            const [record] = decodeMessage(message).answer;

            assert.deepEqual(record.data, {priority: 10, exchange: 'mail.example.test'});
            assert.deepEqual(record.rdata, Buffer.concat([u16(10), name('mail', 'example', 'test')]));
        });

        it('NS and PTR like a CNAME; SRV with its numbers', () => {
            const nsData = pointer => Buffer.concat([lbl('NS1'), ptr(pointer)]);
            const ns     = decodeMessage(compressed(TYPE.NS, nsData)).answer[0];

            assert.deepEqual(ns.data, {target: 'ns1.example.test'});

            const srvData = pointer => Buffer.concat([u16(1), u16(2), u16(443), ptr(pointer)]);
            const srv     = decodeMessage(compressed(TYPE.SRV, srvData)).answer[0];

            assert.deepEqual(srv.data, {priority: 1, weight: 2, port: 443, target: 'example.test'});
            assert.lengthOf(srv.rdata, 6 + 14);
        });

        it('SOA: both names decompressed, the numbers kept', () => {
            const numbers = Buffer.alloc(20);

            numbers.writeUInt32BE(42, 0);
            numbers.writeUInt32BE(300, 16);

            const soaData = pointer => Buffer.concat([lbl('ns1'), ptr(pointer), lbl('host'), ptr(pointer), numbers]);
            const record  = decodeMessage(compressed(TYPE.SOA, soaData)).answer[0];

            assert.deepEqual(record.data, {
                host: 'ns1.example.test', admin: 'host.example.test', serial: 42,
                refresh: 0, retry: 0, expire: 0, minimum: 300
            });
        });

        it('TXT: every string; CAA: flags, tag and value', () => {
            const txt = decodeMessage(compressed(TYPE.TXT, () => Buffer.concat([lbl('v1'), lbl('abc')]))).answer[0];

            assert.deepEqual(txt.data, {strings: ['v1', 'abc']});

            const caaData = () => Buffer.concat([Buffer.from([0]), lbl('issue'), text('letsencrypt.org')]);
            const caa     = decodeMessage(compressed(TYPE.CAA, caaData)).answer[0];

            assert.deepEqual(caa.data, {flags: 0, tag: 'issue', value: 'letsencrypt.org'});
        });

        it('must throw for data of a wrong length', () => {
            assert.throws(() => decodeMessage(compressed(TYPE.MX, () => u16(10))));
            assert.throws(() => decodeMessage(compressed(TYPE.SRV, () => Buffer.alloc(5))));
        });
    });

    describe('SecureResolver.resolve', () => {
        let world;
        let signed;
        let trustAnchors;

        const transport = {query: (host, type) => world.query(host, type)};
        const resolver  = options => new SecureResolver({trustAnchors, transport, mode: 'validate', ...options});

        beforeEach(() => {
            ({world, signed, trustAnchors} = createWorld());
        });

        it('must give the validated records of a type that is not an address', async () => {
            const mx = Buffer.concat([u16(10), name('mail', 'signed', 'test')]);

            world.set('signed.test', TYPE.MX, {answer: signed.records('signed.test', TYPE.MX, [mx], {ttl: 120})});

            const result = await resolver().resolve('signed.test', TYPE.MX);

            assert.isTrue(result.secure);
            assert.closeTo(result.ttl, 120, 1);
            assert.deepEqual(result.records.map(record => record.data), [{priority: 10, exchange: 'mail.signed.test'}]);
            assert.deepEqual(result.records[0].rdata, mx);
        });

        it('must refuse an MX answer whose signature does not fit (the data was changed)', async () => {
            const good   = Buffer.concat([u16(10), name('ok')]);
            const other  = Buffer.concat([u16(10), name('bad')]);
            const set    = signed.records('signed.test', TYPE.MX, [good]);
            const fake   = signed.records('signed.test', TYPE.MX, [other], {signed: false});
            const isMx   = record => record.type === TYPE.MX;
            const forged = fake.filter(isMx).concat(set.filter(record => !isMx(record)));

            world.set('signed.test', TYPE.MX, {answer: forged});

            try {
                await resolver().resolve('signed.test', TYPE.MX);
                assert.fail('must be rejected');
            } catch (error) {
                assert.equal(error.code, BOGUS);
            }
        });

        it('must fail with ENODATA, the proof validated, when the name has no records of the type', async () => {
            const types = [TYPE.NS, TYPE.SOA, TYPE.RRSIG, TYPE.NSEC, TYPE.DNSKEY];

            world.set('signed.test', TYPE.TXT, {authority: signed.nsec('signed.test', 'alias.signed.test', types)});

            try {
                await resolver().resolve('signed.test', TYPE.TXT);
                assert.fail('must be rejected');
            } catch (error) {
                assert.equal(error.code, 'ENODATA');
                assert.equal(error.secure, true, 'a denial proven by signatures says so');
            }
        });
    });

    describe('createResolver', () => {
        it('must refuse an unknown type and an unknown mode', async () => {
            const resolver = createResolver({servers: ['127.0.0.1']});

            for (const type of ['NOTATYPE', 0, 70000, 'TYPEx']) {
                try {
                    await resolver.resolve('example.test', type);
                    assert.fail('must be rejected');
                } catch (error) {
                    assert.include(error.message, 'unknown record type');
                }
            }

            assert.throws(() => createResolver({dnssec: 'maybe'}), "dnssec mode must be 'validate'");
        });
    });
});
