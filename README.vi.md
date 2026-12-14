# z-io

Tóm tắt tiếng Việt. Tài liệu chính là [README.md](README.md) (tiếng Anh).

Daemon object store một node cho ZeroUniverse, API tương thích S3 dạng path-style. P0: SigV4 qua header, Put/Get/Head/Delete, ListObjectsV2, multipart. P1: presigned URL, aws-chunked, CopyObject, GC needle mồ côi, multipart bền qua restart.

Dự án độc lập: không liên kết, không được bảo trợ, và không phải sản phẩm của Amazon hay MinIO. "S3" và "Amazon S3" là trademark của Amazon. z-io không dùng logo hay tên thương mại của các bên đó.

Module: `github.com/kzxl/z-io` (Go 1.22). ZeroGo được import qua `replace`. Code S3 và volume nằm trong repo này, không nhét vào ZeroGo.

## P0

- HTTP server `cmd/zio`: địa chỉ lắng nghe, thư mục dữ liệu, một cặp access key/secret, region.
- Path-style `/{bucket}/{key}`.
- PutObject, GetObject, HeadObject, DeleteObject.
- ListObjectsV2: prefix, delimiter, continuation-token, max-keys.
- Multipart: Create, UploadPart, Complete, Abort. ETag multipart là `hex-N` (MD5 của các MD5 part nối nhau, rồi `-` và số part).
- SigV4 qua header `Authorization`. `UNSIGNED-PAYLOAD` và hash SHA-256 của payload đều được. Lệch giờ ±15 phút. So chữ ký bằng constant-time.
- ETag single-part = MD5 hex. CRC32 IEEE nằm trong needle, tách khỏi ETag.
- Giới hạn admission tùy chọn bằng `github.com/kzxl/ZeroGo/resilience/ratelimit` (`-rate`; `0` = không giới hạn).

## P1

- **Presigned URL**: query `X-Amz-Algorithm`, `X-Amz-Credential`, `X-Amz-Date`, `X-Amz-Expires`, `X-Amz-SignedHeaders`, `X-Amz-Signature`. GET và PUT. Hết hạn hoặc sai chữ ký thì từ chối. Tuổi tối đa 7 ngày. Payload của URL là `UNSIGNED-PAYLOAD`.
- **aws-chunked**: `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` (chữ ký từng chunk) và `STREAMING-UNSIGNED-PAYLOAD-TRAILER` (bỏ trailer, không xác thực trailer). PutObject và UploadPart giải mã streaming, không buffer cả object. Cần `x-amz-decoded-content-length`.
- **CopyObject**: `x-amz-copy-source`, cùng bucket hoặc cross-bucket, path-style. `x-amz-metadata-directive` là `COPY` (mặc định) hoặc `REPLACE` (đổi Content-Type). ETag giữ nguyên vì extent được chia sẻ, kể cả multipart `hex-N`.
- **GC needle mồ côi**: `(*meta.Store).GC` quét volume, copy needle còn được object, part multipart, hoặc `WriteNeedle` chưa commit tham chiếu, rồi đổi file. Object sống vẫn đọc được. Không chạy lúc Open.
- **Multipart bền**: Create, UploadPart, Abort, Complete ghi vào `meta.log`. Đóng Store rồi mở lại vẫn Complete hoặc Abort đúng.

## Non-goals

Không làm: erasure coding, replica, IAM, versioning, lifecycle, SSE-KMS, nén trong suốt.

Cũng chưa làm: virtual-host, ListObjects v1, UploadPartCopy, chữ ký trailer (`x-amz-trailer-signature`), min part 5 MiB, nhiều volume, `x-amz-checksum-*`, ACL/tagging/policy. GC không có endpoint HTTP hay vòng lặp nền trong `cmd/zio`. Gọi `Store.GC` từ tiến trình đang giữ Store.

## Layout đĩa

Không one-file-per-object.

- `volume.dat` — needle append-only: header 32 byte (magic, CRC32, size) + payload.
- `meta.log` — journal metadata (object và multipart) + index trong RAM sau khi replay.

Thứ tự commit của PUT thành công: ghi needle → fsync volume → append meta → fsync meta → 200. Crash trước khi meta durable thì Get không thấy object, nên không trả body cụt. Needle đó là mồ côi cho đến `Store.GC`.

GC ghi `volume.dat.new` và `meta.log.new`, rồi đổi tên qua `gc.phase` (`vol` rồi `meta`) để crash giữa chừng rollback hoặc roll forward lúc Open. Xong thì chỉ còn hai file chính.

## Chạy

```powershell
go run ./cmd/zio -addr 127.0.0.1:9000 -data .\data -access-key zioadmin -secret-key zioadmin-secret -region us-east-1
```

Cặp `zioadmin` / `zioadmin-secret` chỉ là khóa demo. Đừng dùng cho dữ liệu thật.

Biến môi trường tương ứng: `ZIO_ADDR`, `ZIO_DATA_DIR`, `ZIO_ACCESS_KEY`, `ZIO_SECRET_KEY`, `ZIO_REGION`, `ZIO_RATE`.

Mặc định: địa chỉ `127.0.0.1:9000`, region `us-east-1`, rate `0` (không giới hạn). Thư mục dữ liệu và cả hai khóa là bắt buộc.

Client path-style (ví dụ rclone): endpoint `http://127.0.0.1:9000`, `force_path_style = true`, region trùng `-region`. Payload hash: `UNSIGNED-PAYLOAD`, SHA-256, `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`, hoặc `STREAMING-UNSIGNED-PAYLOAD-TRAILER`.

## Test

```powershell
go test ./...
```

Test dùng `t.TempDir()`, không phụ thuộc đồng hồ ngoài (skew và hạn presign tiêm `time.Time`). Gồm sign/verify, presign hết hạn / sai chữ ký, aws-chunked, needle, meta, GC, ETag multipart, httptest Put/Get/Head/Delete/List/Copy/overwrite, multipart qua restart, và crash: cắt meta log sau khi needle đã ghi thì Get miss, GC không chạy lúc mở lại.
