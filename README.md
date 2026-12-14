# z-io

Single-node object store daemon for ZeroUniverse, with a path-style S3-compatible API. P0 covers SigV4 header auth, Put/Get/Head/Delete, ListObjectsV2, and multipart upload. P1 adds presigned URLs, aws-chunked bodies, CopyObject, orphan-needle GC, and multipart sessions that survive restart. P1.5 adds a GC loop and admin call, conditional reads and writes, UploadPartCopy, trailer signatures, ListObjects v1, DeleteObjects, health and metrics, and virtual-hosted bucket names. P1.6 checks CRC32, CRC32C, and SHA-256 checksums, adds CORS, and aborts incomplete multipart uploads after a TTL. P1.7 lists in-progress multipart uploads, accepts composite multipart checksums, and returns a stored checksum on GetObject and HeadObject. P1.8 adds per-bucket CORS, SHA-1 and CRC64NVME checksums, and remembers a multipart checksum algorithm. P1.9 rotates volume files at a size limit, stores canned ACLs, and stores object and bucket tags. P1.10 stores a website configuration, a notification document, SSE-S3 and SSE-C for PutObject, and a small lifecycle subset.

Independent project: not affiliated with, endorsed by, or a product of Amazon or MinIO. "S3" and "Amazon S3" are trademarks of Amazon. z-io does not use those parties' logos or trade names.

Module: `github.com/kzxl/z-io` (Go 1.22). ZeroGo is imported through a `replace` directive. S3 and volume code stay in this repo, not inside ZeroGo.

Vietnamese summary: [README.vi.md](README.vi.md).

## P0

- HTTP server `cmd/zio`: listen address, data directory, one access key/secret pair, and region.
- Path-style `/{bucket}/{key}`.
- PutObject, GetObject, HeadObject, DeleteObject.
- ListObjectsV2: prefix, delimiter, continuation-token, max-keys.
- Multipart: CreateMultipartUpload, UploadPart, CompleteMultipartUpload, AbortMultipartUpload. The multipart ETag is `hex-N` (MD5 of the concatenated binary part MD5s, then `-` and the part count).
- SigV4 via the `Authorization` header. Both `UNSIGNED-PAYLOAD` and a SHA-256 payload hash are accepted. Clock skew is ±15 minutes. Signatures are compared in constant time.
- Single-part ETag is the MD5 hex digest. IEEE CRC32 is stored in the needle and is separate from the ETag.
- Optional admission control via `github.com/kzxl/ZeroGo/resilience/ratelimit` (`-rate`; `0` means unlimited).

## P1

- **Presigned URL**: query parameters `X-Amz-Algorithm`, `X-Amz-Credential`, `X-Amz-Date`, `X-Amz-Expires`, `X-Amz-SignedHeaders`, `X-Amz-Signature`. GET and PUT. Expired or incorrectly signed URLs are rejected. Maximum lifetime is 7 days. The URL payload hash is `UNSIGNED-PAYLOAD`.
- **aws-chunked**: `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` (per-chunk signatures) and `STREAMING-UNSIGNED-PAYLOAD-TRAILER`. PutObject and UploadPart decode the stream without buffering the whole object. `x-amz-decoded-content-length` is required. Trailer signatures are covered in P1.5.
- **CopyObject**: `x-amz-copy-source`, same bucket or cross-bucket, path-style. `x-amz-metadata-directive` is `COPY` (default) or `REPLACE` (replaces Content-Type). The ETag is unchanged because extents are shared, including multipart `hex-N` ETags.
- **Orphan-needle GC**: `(*meta.Store).GC` scans the volume, copies needles still referenced by an object, a multipart part, or a `WriteNeedle` that has not committed a reference, then swaps the files. Live objects remain readable. GC does not run on Open. P1.5 can run it on an interval or via `POST /zio/v1/gc`.
- **Durable multipart**: Create, UploadPart, Abort, and Complete are appended to `meta.log`. After the Store is closed and reopened, Complete and Abort still apply to that upload.

## P1.5

- **GC in the process**: `-gc-interval` (for example `1h`, or `0` to disable) runs `Store.GC` in the background. `POST /zio/v1/gc` runs one pass and returns JSON (`needles`, `live`, `orphans`, `before`, `after`, `reclaimed`). The call requires the same SigV4 credentials as the data API. Live objects stay readable.
- **If-Match / If-None-Match**: on GetObject and HeadObject, a match of `If-None-Match` returns 304 and a miss of `If-Match` returns 412. On PutObject and CopyObject, a failed precondition returns 412 and does not replace the object. `*` and a comma-separated list are accepted.
- **UploadPartCopy**: `x-amz-copy-source` on UploadPart, with optional `x-amz-copy-source-range`. Bytes are streamed into a new part. CompleteMultipartUpload rejects a non-final part smaller than 5 MiB (`EntityTooSmall`).
- **Trailer signatures**: `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER` verifies each chunk and `x-amz-trailer-signature`. `STREAMING-UNSIGNED-PAYLOAD-TRAILER` still accepts an unsigned checksum trailer, and verifies `x-amz-trailer-signature` when the client sends one. A bad or missing signed trailer is `SignatureDoesNotMatch` and is not stored.
- **ListObjects v1**: a missing `list-type`, or `list-type=1`, uses `marker` / `NextMarker`. `list-type=2` stays ListObjectsV2.
- **DeleteObjects**: `POST /{bucket}?delete` with a `Content-MD5` of the XML body. Up to 1000 keys. A missing key is reported as deleted. `Quiet=true` omits successful keys. Presigned POST works because query auth is not limited to GET and PUT.
- **Health and metrics**: `GET /health` and `HEAD /health` return `ok` with no credentials. `GET /metrics` is `text/plain` with `uptime_seconds`, `puts`, `gets`, `errors`, `volume_bytes`, and `objects`. These two paths are reserved when the query string is empty.
- **Virtual-hosted buckets**: `bucket.localhost:9000/key` and `bucket.127.0.0.1:9000/key` are recognized automatically when the host is not the listen host. `-virtual-host example.com` uses that base domain. `-virtual-host off` keeps path-style only. Automatic matching is one DNS label, so a bucket with a dot stays path-style (`/my.bucket/key`). An explicit base allows the dot: `my.bucket.example.com` is bucket `my.bucket`.

## P1.6

- **Checksums**: when the client sends `x-amz-checksum-crc32`, `x-amz-checksum-crc32c`, or `x-amz-checksum-sha256`, or `x-amz-checksum-algorithm` of `CRC32`, `CRC32C`, or `SHA256`, the bytes are checked. A mismatch is `BadDigest` and is not stored. A declared `x-amz-trailer` checksum is checked the same way. The response echoes the checksum. `FULL_OBJECT` is accepted on PutObject, CopyObject, and CompleteMultipartUpload. SHA-1 and CRC64NVME were rejected until P1.8. Composite multipart checksums are accepted in P1.7.
- **CORS**: on by default (`-cors permissive`). `OPTIONS` is answered without credentials. Responses include `Access-Control-Allow-Origin: *`. `-cors off` disables it. `-cors https://app.example` echoes that origin only.
- **Incomplete multipart TTL**: `-upload-ttl 24h` (or `0`, the default) aborts uploads older than that at startup and on a timer. DeleteBucket is `BucketNotEmpty` while an upload is still open. After the abort, `Store.GC` can reclaim the part needles. GC keeps the original upload clock.
- **Metrics**: `/metrics` also reports `uploads`, `gc_runs`, `gc_errors`, `gc_reclaimed_bytes`, `uploads_expired`, `put_latency_us`, and `get_latency_us` (averages).
- **Content-MD5**: surrounding space and one pair of quotes are accepted. A value that is not 16-byte standard base64 is `InvalidDigest`. A well-formed value that does not match is still `BadDigest`.

## P1.7

- **ListMultipartUploads**: `GET /{bucket}?uploads` with `prefix`, `delimiter`, `key-marker`, `upload-id-marker`, `max-uploads`, and `encoding-type=url`. Results are ordered by key, then upload id. A delimiter groups keys into `CommonPrefixes`.
- **ListParts**: `GET /{bucket}/{key}?uploadId=` with `max-parts` and `part-number-marker`. Each part includes part number, ETag, size, and last-modified time.
- **Composite checksums**: on CompleteMultipartUpload, `x-amz-checksum-type: COMPOSITE` and a `base64-N` value are the checksum of the concatenated per-part checksums. `N` must be the part count (`InvalidRequest` otherwise). A value mismatch is `BadDigest`. The same form on PutObject or UploadPart is `InvalidRequest`. `FULL_OBJECT` is unchanged. Optional per-part checksums in the complete XML are checked when every part includes the same algorithm.
- **Stored checksums**: a checksum accepted on PutObject or CompleteMultipartUpload is stored with the object. GetObject and HeadObject return it only when `x-amz-checksum-mode: ENABLED`. Composite values keep the `-N` suffix. CopyObject keeps the source checksum unless the copy request supplies its own. The value survives restart and GC.

## P1.8

- **Bucket CORS**: `PUT`, `GET`, and `DELETE /{bucket}?cors`. Put replaces the whole document and requires `Content-MD5`. Each rule has allowed origins (a single `*` wildcard is allowed), methods (`GET`, `PUT`, `POST`, `DELETE`, `HEAD`), optional headers, expose headers, and max-age. A stored document is what that bucket uses, including when `-cors` is `off`. A request that matches no rule omits `Access-Control-Allow-Origin`. A bucket with no document keeps the process-wide `-cors` mode. The document survives restart and GC. Delete on a bucket that has no document is 204. Get with no document is `NoSuchCORSConfiguration`.
- **SHA-1 and CRC64NVME**: same write check, stored value, response echo, and Get/Head retrieval as CRC32, CRC32C, and SHA-256. Retrieval still requires `x-amz-checksum-mode: ENABLED`. SHA-1 accepts `FULL_OBJECT` and `COMPOSITE`. CRC64NVME is `FULL_OBJECT` only. A composite type or `base64-N` value for CRC64NVME is `InvalidRequest`.
- **Multipart checksum algorithm**: CreateMultipartUpload stores `x-amz-checksum-algorithm` and `x-amz-checksum-type` when the client sends an algorithm. The default type is `COMPOSITE`, or `FULL_OBJECT` for CRC64NVME. The response repeats both headers. Each UploadPart must include that algorithm's checksum. ListParts returns the upload algorithm and each stored part checksum. ListMultipartUploads includes the algorithm. CompleteMultipartUpload uses the stored algorithm when the complete request omits one, and rejects a different algorithm or type.

## P1.9

- **Multi-volume**: `-volume-max-size` (bytes, or a `K`/`M`/`G` or `KiB`/`MiB`/`GiB` suffix; `0` disables) opens a new append-only file when the active volume has reached that end offset and already holds a needle. Volume 0 stays `volume.dat`. Later files are `volume-000001.dat`, `volume-000002.dat`, and so on. A needle is not split, so one append can finish past the limit. The meta record stores volume id, offset, and length. Get, Head, Range, CopyObject, multipart, checksums, and GC read across those files. GC compacts each volume that has an orphan needle or a torn tail and leaves the others in place. `gc.phase` still rolls back or forward every volume file that was being swapped.
- **ACL**: canned ACLs on PutObject, CreateBucket, `PUT ?acl`, and `GET ?acl` for the bucket and the object. Object values: `private` (default), `public-read`, `public-read-write`, `authenticated-read`, `bucket-owner-read`, `bucket-owner-full-control`, `aws-exec-read`. Bucket values use `log-delivery-write` instead of `aws-exec-read`. `public-read` and `public-read-write` allow anonymous GET and HEAD of that object. On a bucket they allow anonymous ListObjects and HeadBucket. Writes still require SigV4, including when the canned ACL is `public-read-write`. A request that presents a signature is checked; a bad signature is rejected even if the ACL would allow an anonymous read. CopyObject uses `x-amz-acl` or `private`. The value survives restart and GC. GetObjectAcl and GetBucketAcl also return `x-amz-acl`.
- **Tagging**: `PUT`, `GET`, and `DELETE ?tagging` on an object (at most 10 tags) and a bucket (at most 50). Put requires `Content-MD5`. PutObject and CreateMultipartUpload accept `x-amz-tagging` as `key=value` pairs joined by `&`. CopyObject follows `x-amz-tagging-directive`: `COPY` (default) or `REPLACE`. A later PutObject replaces tags. Tags survive restart and GC.

## P1.10

- **Website**: `PUT`, `GET`, and `DELETE /{bucket}?website`. The document may set an index suffix, an optional error-document key, `RedirectAllRequestsTo` (host and optional `http` or `https`), and up to 10 routing rules. A rule matches `KeyPrefixEquals` and redirects with `HostName`, `ReplaceKeyPrefixWith` or `ReplaceKeyWith`, and code 301, 302, or 307. Put requires `Content-MD5`. Anonymous GET and HEAD with an empty query string use the document when the bucket canned ACL is `public-read` or `public-read-write`. The bucket root and a key ending in `/` return the index object when that object is also public-read. A missing key returns the error document with status 404 when that object is public-read. A redirect response has an empty body and a `Location` header. Signed and presigned requests stay on the REST API, so a signed ListObjects is unchanged. Anonymous ListObjects still works when the query string is not empty, for example `?list-type=2`. Error-code conditions and HTML error pages are not implemented.
- **Notification**: `PUT`, `GET`, and `DELETE /{bucket}?notification` store the XML. Put requires `Content-MD5`. Get with no document returns an empty `NotificationConfiguration`. Topic, queue, CloudFunction, and EventBridge elements are stored and returned. They are not sent to SNS, SQS, or Lambda. `-notify-webhook` (or `ZIO_NOTIFY_WEBHOOK`) is an optional `http` or `https` URL. When the stored document contains one of those elements, a successful object create or delete POSTs JSON `{"bucket","key","event"}` to that URL. The POST times out after 2 seconds and is not retried. Event filters in the XML are not evaluated. An empty webhook means delivery is a no-op.
- **SSE-S3 and SSE-C**: PutObject with `x-amz-server-side-encryption: AES256` encrypts the payload with AES-256-CTR. The 32-byte key comes from `-sse-key` or `ZIO_SSE_KEY` (standard base64 or 64 hex characters) and is not written under the data directory. A missing key rejects SSE-S3. Losing the key leaves those objects unreadable. SSE-C uses `x-amz-server-side-encryption-customer-algorithm`, `x-amz-server-side-encryption-customer-key`, and `x-amz-server-side-encryption-customer-key-MD5`. The customer key is not stored. The object stores the key MD5 and a random IV. GetObject and HeadObject echo the SSE headers and require the same SSE-C key. Range reads decrypt. Content-MD5, the single-part ETag, and checksum headers are of the plaintext. CopyObject keeps the source ciphertext. A copy that asks for a different encryption mode is `NotImplemented`. A checksum on CopyObject of an encrypted object is `NotImplemented`. Multipart uploads and SSE-KMS are `NotImplemented`. Bucket default encryption (`?encryption`) is not implemented. The needle CRC detects torn ciphertext. It is not an authentication tag.
- **Lifecycle**: `PUT`, `GET`, and `DELETE /{bucket}?lifecycle`. Put requires `Content-MD5`. An enabled rule may set `Expiration/Days` and `AbortIncompleteMultipartUpload/DaysAfterInitiation`, with a prefix from `Filter/Prefix` or `Prefix`. Age is the object `ModTime`, or the upload creation time, plus Days×24h. It is not midnight UTC. At most 100 rules and 36500 days. Every matching enabled rule applies. Disabled rules are stored and ignored. `-lifecycle-interval` (or `ZIO_LIFECYCLE_INTERVAL`, `0` disables) runs the rules in the process, including once at start. Expiration deletes the current object. There are no versions. Transitions, a date expiration, tag filters, and noncurrent actions are rejected.

Versioning is not in this release. Version ids and delete markers would change Get, Delete, List, and GC for every object, so that work stays a later batch.

CreateBucket, HeadBucket, DeleteBucket, ListBuckets, and GetBucketLocation were already enough for a basic path-style client. `scripts/zprobe` writes ZProbe loadtest JSON (unsigned 403, presigned GET soak, SlowDown, PUT overwrite, Range). Presigns expire after one hour. ZProbe does not sign requests itself.

## Non-goals

Not implemented: erasure coding, replica clusters, a full IAM or bucket-policy language, versioning, SSE-KMS, bucket default encryption, multipart SSE, object lock, S3 Select, lifecycle transitions, and transparent compression. Grant lists other than a canned ACL are not stored. Anonymous writes are not accepted. Website routing does not apply to signed requests. Notification delivery is the optional webhook described above, not a topic or queue service.

## Disk layout

Not one file per object.

- `volume.dat` — volume 0, append-only needles: 32-byte header (magic, CRC32, size) plus payload.
- `volume-000001.dat`, `volume-000002.dat`, … — later volumes when `-volume-max-size` rotates. Each needle is stored as volume id, offset, and length.
- `meta.log` — metadata journal (objects, ACLs, tags, CORS, website, notification, lifecycle, SSE mode, SSE-C key MD5, SSE IV, and multipart) plus an in-memory index rebuilt by replay. The SSE-S3 key and SSE-C customer keys are not in this file.

Commit order of a successful PUT: write needle → fsync volume → append meta → fsync meta → 200. A crash before the meta record is durable means Get does not see the object, so the server does not return a truncated body. That needle stays orphaned until `Store.GC`.

GC writes a `.new` file for each volume it compacts, plus `meta.log.new`, then renames through `gc.phase` (`vol`, then `meta`) so a crash mid-swap rolls back or rolls forward on Open. Volumes with no orphans are left in place. After a successful GC, the `.new`, `.bak`, and phase files are gone.

## Run

```powershell
go run ./cmd/zio -addr 127.0.0.1:9000 -data .\data -access-key zioadmin -secret-key zioadmin-secret -region us-east-1
```

`zioadmin` / `zioadmin-secret` are demo keys only. Do not use them for real data.

Matching environment variables: `ZIO_ADDR`, `ZIO_DATA_DIR`, `ZIO_ACCESS_KEY`, `ZIO_SECRET_KEY`, `ZIO_REGION`, `ZIO_RATE`, `ZIO_GC_INTERVAL`, `ZIO_UPLOAD_TTL`, `ZIO_VIRTUAL_HOST`, `ZIO_CORS`, `ZIO_VOLUME_MAX_SIZE`, `ZIO_LIFECYCLE_INTERVAL`, `ZIO_SSE_KEY`, `ZIO_NOTIFY_WEBHOOK`.

Defaults: address `127.0.0.1:9000`, region `us-east-1`, rate `0` (unlimited), GC interval `0` (no background GC), upload TTL `0` (incomplete uploads are kept), virtual-host auto, CORS `permissive`, volume max size `0` (keep appending to the active volume), lifecycle interval `0` (stored rules are not applied), SSE key unset (SSE-S3 requests fail), notification webhook unset (delivery is a no-op). Data directory and both keys are required.

```powershell
go run ./cmd/zio -addr 127.0.0.1:9000 -data .\data -access-key zioadmin -secret-key zioadmin-secret -region us-east-1 -gc-interval 1h
```

Path-style client (for example rclone): endpoint `http://127.0.0.1:9000`, `force_path_style = true`, region equal to `-region`. Payload hash may be `UNSIGNED-PAYLOAD`, a SHA-256 digest, `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`, `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`, or `STREAMING-UNSIGNED-PAYLOAD-TRAILER`.

`GET /health` does not require a signature. `POST /zio/v1/gc` does. That path is reserved and is not a bucket key.

## Test

```powershell
go test ./...
```

Tests use `t.TempDir()` and do not depend on the wall clock (skew and presign expiry inject `time.Time`). Coverage includes sign/verify, expired and bad presignatures, aws-chunked, trailer signatures, checksum headers (CRC32, CRC32C, SHA-1, SHA-256, CRC64NVME), composite multipart checksums, checksum retrieval, ListParts (including part checksums), ListMultipartUploads, process-wide and per-bucket CORS, needles, meta, GC (including `POST /zio/v1/gc` and compaction across more than one volume), multipart ETag, the 5 MiB part minimum, upload TTL plus GC, httptest Put/Get/Head/Delete/List v1 and v2/Copy/UploadPartCopy/DeleteObjects/conditional headers/health/metrics/virtual host (including a dotted bucket), canned ACLs (anonymous GET/HEAD/List for `public-read`, SigV4 otherwise), object and bucket tagging, CopyObject tag directive, multipart across restart and across volume files, website index, error document, and prefix redirect, notification XML plus the optional webhook, lifecycle abort and expiration, SSE-S3 and SSE-C (including range, restart, and GC), and crash behavior: truncating the meta log after the needle is written makes Get miss, and Open does not run GC.

```powershell
go run ./scripts/zprobe -endpoint http://127.0.0.1:9000 -seed
```
