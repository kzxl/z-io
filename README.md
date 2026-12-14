# z-io

Single-node object store daemon for ZeroUniverse, with a path-style S3-compatible API. P0 covers SigV4 header auth, Put/Get/Head/Delete, ListObjectsV2, and multipart upload. P1 adds presigned URLs, aws-chunked bodies, CopyObject, orphan-needle GC, and multipart sessions that survive restart.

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
- **aws-chunked**: `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` (per-chunk signatures) and `STREAMING-UNSIGNED-PAYLOAD-TRAILER` (trailers are discarded and not authenticated). PutObject and UploadPart decode the stream without buffering the whole object. `x-amz-decoded-content-length` is required.
- **CopyObject**: `x-amz-copy-source`, same bucket or cross-bucket, path-style. `x-amz-metadata-directive` is `COPY` (default) or `REPLACE` (replaces Content-Type). The ETag is unchanged because extents are shared, including multipart `hex-N` ETags.
- **Orphan-needle GC**: `(*meta.Store).GC` scans the volume, copies needles still referenced by an object, a multipart part, or a `WriteNeedle` that has not committed a reference, then swaps the files. Live objects remain readable. GC does not run on Open.
- **Durable multipart**: Create, UploadPart, Abort, and Complete are appended to `meta.log`. After the Store is closed and reopened, Complete and Abort still apply to that upload.

## Non-goals

Not implemented: erasure coding, replication, IAM, versioning, lifecycle, SSE-KMS, transparent compression.

Also not implemented: virtual-hosted-style requests, ListObjects v1, UploadPartCopy, trailer signatures (`x-amz-trailer-signature`), the 5 MiB minimum part size, multiple volumes, `x-amz-checksum-*`, ACL, tagging, and bucket policy. GC has no HTTP endpoint and no background loop in `cmd/zio`. Call `Store.GC` from the process that holds the Store.

## Disk layout

Not one file per object.

- `volume.dat` — append-only needles: 32-byte header (magic, CRC32, size) plus payload.
- `meta.log` — metadata journal (objects and multipart) plus an in-memory index rebuilt by replay.

Commit order of a successful PUT: write needle → fsync volume → append meta → fsync meta → 200. A crash before the meta record is durable means Get does not see the object, so the server does not return a truncated body. That needle stays orphaned until `Store.GC`.

GC writes `volume.dat.new` and `meta.log.new`, then renames through `gc.phase` (`vol`, then `meta`) so a crash mid-swap rolls back or rolls forward on Open. After a successful GC, only the two primary files remain.

## Run

```powershell
go run ./cmd/zio -addr 127.0.0.1:9000 -data .\data -access-key zioadmin -secret-key zioadmin-secret -region us-east-1
```

`zioadmin` / `zioadmin-secret` are demo keys only. Do not use them for real data.

Matching environment variables: `ZIO_ADDR`, `ZIO_DATA_DIR`, `ZIO_ACCESS_KEY`, `ZIO_SECRET_KEY`, `ZIO_REGION`, `ZIO_RATE`.

Defaults: address `127.0.0.1:9000`, region `us-east-1`, rate `0` (unlimited). Data directory and both keys are required.

Path-style client (for example rclone): endpoint `http://127.0.0.1:9000`, `force_path_style = true`, region equal to `-region`. Payload hash may be `UNSIGNED-PAYLOAD`, a SHA-256 digest, `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`, or `STREAMING-UNSIGNED-PAYLOAD-TRAILER`.

## Test

```powershell
go test ./...
```

Tests use `t.TempDir()` and do not depend on the wall clock (skew and presign expiry inject `time.Time`). Coverage includes sign/verify, expired and bad presignatures, aws-chunked, needles, meta, GC, multipart ETag, httptest Put/Get/Head/Delete/List/Copy/overwrite, multipart across restart, and crash behavior: truncating the meta log after the needle is written makes Get miss, and Open does not run GC.
