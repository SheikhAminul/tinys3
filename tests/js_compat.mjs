// Integration tests with the AWS SDK for JavaScript v3 and aws4fetch (the client TareAI uses).
// Usage: node tests/js_compat.mjs http://127.0.0.1:9100   (run from a folder with these packages installed)
import { S3Client, PutObjectCommand, GetObjectCommand, ListObjectsV2Command, DeleteObjectCommand, HeadObjectCommand } from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import { Upload } from "@aws-sdk/lib-storage";
import { AwsClient } from "aws4fetch";
import { Readable } from "node:stream";
import { createHash, randomBytes } from "node:crypto";

const EP = process.argv[2] || "http://127.0.0.1:9100";
const creds = { accessKeyId: "TESTACCESSKEY0001", secretAccessKey: "testsecretkey-0123456789abcdefghijklmn" };
let passed = 0;
const check = (name, cond, info = "") => { if (!cond) { console.log("FAIL", name, info); process.exit(1); } passed++; };
const md5 = (b) => createHash("md5").update(b).digest("hex");

const s3 = new S3Client({ endpoint: EP, region: "us-east-1", forcePathStyle: true, credentials: creds });
const body = randomBytes(300_000);

// Buffer body: the SDK adds a CRC32 checksum (header or aws-chunked trailer, depending on version).
let r = await s3.send(new PutObjectCommand({ Bucket: "tare", Key: "js/buf", Body: body }));
check("sdk put buffer", r.ETag === `"${md5(body)}"`, r.ETag);
let g = await s3.send(new GetObjectCommand({ Bucket: "tare", Key: "js/buf", ChecksumMode: "ENABLED" }));
check("sdk get", Buffer.from(await g.Body.transformToByteArray()).equals(body));
check("sdk checksum back", !!g.ChecksumCRC32, JSON.stringify(Object.keys(g)));

// Stream body with a known length: sent as aws-chunked with a trailing checksum.
r = await s3.send(new PutObjectCommand({ Bucket: "tare", Key: "js/stream", Body: Readable.from([body.subarray(0, 100_000), body.subarray(100_000)]), ContentLength: body.length }));
g = await s3.send(new GetObjectCommand({ Bucket: "tare", Key: "js/stream" }));
check("sdk stream put", Buffer.from(await g.Body.transformToByteArray()).equals(body));
for (const alg of ["CRC32C", "SHA256", "SHA1"]) {
  await s3.send(new PutObjectCommand({ Bucket: "tare", Key: `js/s-${alg}`, Body: Readable.from([body]), ContentLength: body.length, ChecksumAlgorithm: alg }));
  g = await s3.send(new GetObjectCommand({ Bucket: "tare", Key: `js/s-${alg}`, ChecksumMode: "ENABLED" }));
  check(`sdk stream ${alg}`, Buffer.from(await g.Body.transformToByteArray()).equals(body) && !!g[`Checksum${alg}`]);
}
const h = await s3.send(new HeadObjectCommand({ Bucket: "tare", Key: "js/stream" }));
check("sdk head", h.ContentLength === body.length);
const url = await getSignedUrl(s3, new GetObjectCommand({ Bucket: "tare", Key: "js/buf" }), { expiresIn: 60 });
let f = await fetch(url);
check("sdk presigned", f.status === 200 && Buffer.from(await f.arrayBuffer()).equals(body));
const putUrl = await getSignedUrl(s3, new PutObjectCommand({ Bucket: "tare", Key: "js/presigned-put" }), { expiresIn: 60 });
f = await fetch(putUrl, { method: "PUT", body: "hi" });
check("sdk presigned put", f.status === 200, await f.text());

// aws4fetch, exactly as TareAI's lib/storage/objects.ts calls it.
const aws = new AwsClient({ ...creds, service: "s3", region: "auto" });
const base = `${EP}/tare`;
f = await aws.fetch(`${base}/tare/a.txt`, { method: "PUT", body: "hello tare", headers: { "Content-Type": "text/plain", "Content-Length": "10" } });
check("aws4fetch put", f.ok, await f.text());
f = await aws.fetch(`${base}/tare/stream.bin`, { method: "PUT", body: body, headers: { "X-Amz-Content-Sha256": "UNSIGNED-PAYLOAD", "Content-Length": String(body.length) } });
check("aws4fetch unsigned put", f.ok, await f.text());
f = await aws.fetch(`${base}/tare/stream.bin`);
check("aws4fetch get", f.ok && Buffer.from(await f.arrayBuffer()).equals(body) && f.headers.get("content-length") == String(body.length));
f = await aws.fetch(`${base}/tare/a.txt`);
check("aws4fetch get type", (await f.text()) === "hello tare" && f.headers.get("content-type") === "text/plain");
f = await aws.fetch(`${base}?list-type=2&prefix=tare/`);
const xml = await f.text();
check("aws4fetch list", f.ok && xml.includes("<Key>tare/a.txt</Key>") && xml.includes("<LastModified>"), xml);
f = await aws.fetch(`${base}/tare/a.txt`, { method: "DELETE" });
check("aws4fetch delete", f.status === 204);
f = await aws.fetch(`${base}/tare/a.txt`, { method: "DELETE" });
check("aws4fetch delete again", f.status === 204 || f.status === 404);
f = await aws.fetch(`${base}/tare/a.txt`);
check("aws4fetch gone", f.status === 404);

// Paging through ListObjectsV2 with the SDK.
for (let i = 0; i < 12; i++) await s3.send(new PutObjectCommand({ Bucket: "tare", Key: `js/p/${i}`, Body: "x" }));
let keys = [], token;
do {
  const l = await s3.send(new ListObjectsV2Command({ Bucket: "tare", Prefix: "js/p/", MaxKeys: 5, ContinuationToken: token }));
  keys.push(...(l.Contents || []).map((o) => o.Key));
  token = l.NextContinuationToken;
} while (token);
check("sdk paging", keys.length === 12, keys);
// Multipart through lib-storage: 4 parts sent in parallel, with the SDK's default checksums, then a stream of unknown length.
const big = randomBytes(17_000_000);
let up = await new Upload({ client: s3, params: { Bucket: "tare", Key: "js/big", Body: big }, partSize: 5 * 1024 * 1024, queueSize: 4 }).done();
check("lib-storage etag", /-4"$/.test(up.ETag), up.ETag);
g = await s3.send(new GetObjectCommand({ Bucket: "tare", Key: "js/big", ChecksumMode: "ENABLED" }));
check("lib-storage body", Buffer.from(await g.Body.transformToByteArray()).equals(big));
g = await s3.send(new GetObjectCommand({ Bucket: "tare", Key: "js/big", Range: "bytes=5242870-5242889" }));
check("lib-storage range across parts", Buffer.from(await g.Body.transformToByteArray()).equals(big.subarray(5242870, 5242890)));
up = await new Upload({ client: s3, params: { Bucket: "tare", Key: "js/big-stream", Body: Readable.from((function* () { for (let i = 0; i < big.length; i += 65536) yield big.subarray(i, i + 65536); })()), ChecksumAlgorithm: "CRC32C" }, queueSize: 2 }).done();
g = await s3.send(new GetObjectCommand({ Bucket: "tare", Key: "js/big-stream", ChecksumMode: "ENABLED" }));
check("lib-storage stream body", Buffer.from(await g.Body.transformToByteArray()).equals(big));
check("lib-storage stream checksum", !!g.ChecksumCRC32C, JSON.stringify(g.ChecksumType));
for (const k of ["js/big", "js/big-stream"]) await s3.send(new DeleteObjectCommand({ Bucket: "tare", Key: k }));

await s3.send(new DeleteObjectCommand({ Bucket: "tare", Key: "js/buf" }));
console.log(`ok: ${passed} checks passed`);
