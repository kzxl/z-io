# z-io

Tóm tắt tiếng Việt. Tài liệu chính là [README.md](README.md) (tiếng Anh).

Daemon object store một node cho ZeroUniverse, API tương thích S3 dạng path-style. P0: SigV4 qua header, Put/Get/Head/Delete, ListObjectsV2, multipart. P1: presigned URL, aws-chunked, CopyObject, GC needle mồ côi, multipart bền qua restart. P1.5: vòng GC và endpoint admin, header điều kiện, UploadPartCopy, chữ ký trailer, ListObjects v1, DeleteObjects, health/metrics, virtual-host. P1.6: kiểm CRC32, CRC32C và SHA-256, CORS, và hủy multipart dở sau một TTL. P1.7: liệt kê multipart dở, checksum composite, và trả checksum đã lưu khi Get/Head. P1.8: CORS theo bucket, checksum SHA-1 và CRC64NVME, và nhớ thuật toán checksum của multipart. P1.9: xoay file volume theo trần kích thước, ACL canned, và tag của object/bucket. P1.10: cấu hình website, document notification, SSE-S3 và SSE-C cho PutObject, và một phần lifecycle nhỏ.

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
- **aws-chunked**: `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` (chữ ký từng chunk) và `STREAMING-UNSIGNED-PAYLOAD-TRAILER`. PutObject và UploadPart giải mã streaming, không buffer cả object. Cần `x-amz-decoded-content-length`. Chữ ký trailer nằm ở P1.5.
- **CopyObject**: `x-amz-copy-source`, cùng bucket hoặc cross-bucket, path-style. `x-amz-metadata-directive` là `COPY` (mặc định) hoặc `REPLACE` (đổi Content-Type). ETag giữ nguyên vì extent được chia sẻ, kể cả multipart `hex-N`.
- **GC needle mồ côi**: `(*meta.Store).GC` quét volume, copy needle còn được object, part multipart, hoặc `WriteNeedle` chưa commit tham chiếu, rồi đổi file. Object sống vẫn đọc được. Không chạy lúc Open. P1.5 chạy theo chu kỳ hoặc `POST /zio/v1/gc`.
- **Multipart bền**: Create, UploadPart, Abort, Complete ghi vào `meta.log`. Đóng Store rồi mở lại vẫn Complete hoặc Abort đúng.

## P1.5

- **GC trong tiến trình**: `-gc-interval` (ví dụ `1h`, `0` = tắt) gọi `Store.GC` nền. `POST /zio/v1/gc` chạy một lần và trả JSON (`needles`, `live`, `orphans`, `before`, `after`, `reclaimed`). Cần cùng cặp SigV4 với API dữ liệu. Object sống vẫn đọc được.
- **If-Match / If-None-Match**: GetObject và HeadObject trả 304 khi `If-None-Match` khớp, 412 khi `If-Match` không khớp. PutObject và CopyObject trả 412 và không ghi đè khi điều kiện sai. Nhận `*` và danh sách cách nhau bởi dấu phẩy.
- **UploadPartCopy**: `x-amz-copy-source` trên UploadPart, kèm `x-amz-copy-source-range` nếu có. Byte được stream thành part mới. CompleteMultipartUpload từ chối part không phải part cuối nếu nhỏ hơn 5 MiB (`EntityTooSmall`).
- **Chữ ký trailer**: `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER` kiểm từng chunk và `x-amz-trailer-signature`. `STREAMING-UNSIGNED-PAYLOAD-TRAILER` vẫn nhận trailer checksum không ký, và kiểm `x-amz-trailer-signature` khi client gửi. Sai hoặc thiếu chữ ký ở chế độ có ký thì `SignatureDoesNotMatch`, không lưu object.
- **ListObjects v1**: không có `list-type`, hoặc `list-type=1`, dùng `marker` / `NextMarker`. `list-type=2` vẫn là ListObjectsV2.
- **DeleteObjects**: `POST /{bucket}?delete`, bắt buộc `Content-MD5` của body XML. Tối đa 1000 key. Key không tồn tại vẫn tính là đã xóa. `Quiet=true` không liệt kê key thành công. Presigned POST dùng được vì query auth không khóa ở GET/PUT.
- **Health và metrics**: `GET /health` và `HEAD /health` trả `ok`, không cần credential. `GET /metrics` là `text/plain`: `uptime_seconds`, `puts`, `gets`, `errors`, `volume_bytes`, `objects`. Hai path này được dành riêng khi query rỗng.
- **Virtual-host**: `bucket.localhost:9000/key` và `bucket.127.0.0.1:9000/key` được nhận khi Host khác địa chỉ lắng nghe. `-virtual-host example.com` dùng domain đó. `-virtual-host off` chỉ path-style. Chế độ tự nhận chỉ một label DNS, nên bucket có dấu chấm dùng path-style (`/my.bucket/key`). Base chỉ định thì cho phép dấu chấm: `my.bucket.example.com` là bucket `my.bucket`.

## P1.6

- **Checksum**: client gửi `x-amz-checksum-crc32`, `x-amz-checksum-crc32c`, `x-amz-checksum-sha256`, hoặc `x-amz-checksum-algorithm` là `CRC32` / `CRC32C` / `SHA256` thì byte được kiểm. Lệch là `BadDigest` và không lưu. Trailer khai trong `x-amz-trailer` cũng vậy. Response trả lại checksum. `FULL_OBJECT` dùng được trên PutObject, CopyObject và CompleteMultipartUpload. SHA-1 và CRC64NVME bị từ chối cho đến P1.8. Checksum composite multipart được nhận ở P1.7.
- **CORS**: bật mặc định (`-cors permissive`). `OPTIONS` không cần credential. Response có `Access-Control-Allow-Origin: *`. `-cors off` tắt. `-cors https://app.example` chỉ echo đúng origin đó.
- **TTL multipart dở**: `-upload-ttl 24h` (`0` là mặc định, giữ upload) hủy upload cũ hơn mức đó lúc khởi động và theo nhịp. DeleteBucket trả `BucketNotEmpty` khi còn upload. Sau khi hủy, `Store.GC` thu needle của part. GC giữ nguyên giờ tạo upload.
- **Metrics**: `/metrics` thêm `uploads`, `gc_runs`, `gc_errors`, `gc_reclaimed_bytes`, `uploads_expired`, `put_latency_us`, `get_latency_us` (trung bình).
- **Content-MD5**: chấp nhận khoảng trắng hai đầu và một cặp dấu nháy. Giá trị không phải base64 chuẩn 16 byte là `InvalidDigest`. Đúng dạng nhưng không khớp vẫn là `BadDigest`.

## P1.7

- **ListMultipartUploads**: `GET /{bucket}?uploads` với `prefix`, `delimiter`, `key-marker`, `upload-id-marker`, `max-uploads`, và `encoding-type=url`. Thứ tự là key, rồi upload id. `delimiter` gom key vào `CommonPrefixes`.
- **ListParts**: `GET /{bucket}/{key}?uploadId=` với `max-parts` và `part-number-marker`. Mỗi part có số part, ETag, kích thước, và thời điểm sửa.
- **Checksum composite**: trên CompleteMultipartUpload, `x-amz-checksum-type: COMPOSITE` và giá trị `base64-N` là checksum của các checksum từng part nối lại. `N` phải bằng số part (`InvalidRequest` nếu không khớp). Giá trị lệch là `BadDigest`. Cùng dạng đó trên PutObject hoặc UploadPart là `InvalidRequest`. `FULL_OBJECT` giữ nguyên. Checksum từng part trong XML complete được kiểm khi mọi part dùng cùng thuật toán.
- **Checksum đã lưu**: checksum được chấp nhận lúc PutObject hoặc CompleteMultipartUpload được lưu cùng object. GetObject và HeadObject chỉ trả lại khi có `x-amz-checksum-mode: ENABLED`. Giá trị composite giữ hậu tố `-N`. CopyObject giữ checksum nguồn, trừ khi request copy gửi checksum riêng. Giá trị còn sau restart và GC.

## P1.8

- **CORS theo bucket**: `PUT`, `GET`, và `DELETE /{bucket}?cors`. Put thay cả document và bắt buộc `Content-MD5`. Mỗi rule có origin được phép (một dấu `*` wildcard), method (`GET`, `PUT`, `POST`, `DELETE`, `HEAD`), header tùy chọn, expose header, và max-age. Bucket đã lưu document thì dùng document đó, kể cả khi `-cors` là `off`. Request không khớp rule thì không có `Access-Control-Allow-Origin`. Bucket chưa có document thì dùng chế độ `-cors` của tiến trình. Document còn sau restart và GC. Delete khi chưa có document trả 204. Get khi chưa có document là `NoSuchCORSConfiguration`.
- **SHA-1 và CRC64NVME**: cùng đường kiểm lúc ghi, lưu, echo response, và trả lại ở Get/Head như CRC32, CRC32C và SHA-256. Get/Head vẫn cần `x-amz-checksum-mode: ENABLED`. SHA-1 nhận `FULL_OBJECT` và `COMPOSITE`. CRC64NVME chỉ `FULL_OBJECT`. Type composite hoặc giá trị `base64-N` cho CRC64NVME là `InvalidRequest`.
- **Thuật toán checksum multipart**: CreateMultipartUpload lưu `x-amz-checksum-algorithm` và `x-amz-checksum-type` khi client gửi thuật toán. Type mặc định là `COMPOSITE`, riêng CRC64NVME là `FULL_OBJECT`. Response trả lại cả hai header. Mỗi UploadPart phải gửi checksum đúng thuật toán đó. ListParts trả thuật toán của upload và checksum từng part đã lưu. ListMultipartUploads kèm thuật toán. CompleteMultipartUpload dùng thuật toán đã lưu khi request complete không gửi, và từ chối thuật toán hoặc type khác.

## P1.9

- **Nhiều volume**: `-volume-max-size` (byte, hoặc hậu tố `K`/`M`/`G` hay `KiB`/`MiB`/`GiB`; `0` = tắt) mở file append-only mới khi volume đang ghi đã chạm offset đó và đã có needle. Volume 0 vẫn là `volume.dat`. File sau là `volume-000001.dat`, `volume-000002.dat`, … Needle không bị cắt, nên một lần ghi có thể vượt trần. Meta lưu id volume, offset và độ dài. Get, Head, Range, CopyObject, multipart, checksum và GC đọc qua các file đó. GC nén từng volume có needle mồ côi hoặc đuôi rách, volume sạch giữ nguyên. `gc.phase` vẫn rollback hoặc roll forward mọi file volume đang đổi.
- **ACL**: canned ACL trên PutObject, CreateBucket, `PUT ?acl` và `GET ?acl` cho bucket và object. Object: `private` (mặc định), `public-read`, `public-read-write`, `authenticated-read`, `bucket-owner-read`, `bucket-owner-full-control`, `aws-exec-read`. Bucket dùng `log-delivery-write` thay cho `aws-exec-read`. `public-read` và `public-read-write` cho phép GET và HEAD không chữ ký với object đó. Trên bucket thì cho phép ListObjects và HeadBucket không chữ ký. Ghi vẫn cần SigV4, kể cả `public-read-write`. Request có chữ ký thì phải đúng; chữ ký sai bị từ chối dù ACL cho phép đọc ẩn danh. CopyObject dùng `x-amz-acl` hoặc `private`. Giá trị còn sau restart và GC. GetObjectAcl và GetBucketAcl cũng trả `x-amz-acl`.
- **Tagging**: `PUT`, `GET` và `DELETE ?tagging` trên object (tối đa 10 tag) và bucket (tối đa 50). Put bắt buộc `Content-MD5`. PutObject và CreateMultipartUpload nhận `x-amz-tagging` dạng `key=value` nối bằng `&`. CopyObject theo `x-amz-tagging-directive`: `COPY` (mặc định) hoặc `REPLACE`. PutObject sau đó thay bộ tag. Tag còn sau restart và GC.

## P1.10

- **Website**: `PUT`, `GET` và `DELETE /{bucket}?website`. Document có thể đặt hậu tố index, key error document (tùy chọn), `RedirectAllRequestsTo` (host và `http` hoặc `https`), và tối đa 10 routing rule. Rule khớp `KeyPrefixEquals` rồi redirect bằng `HostName`, `ReplaceKeyPrefixWith` hoặc `ReplaceKeyWith`, mã 301, 302 hoặc 307. Put bắt buộc `Content-MD5`. GET và HEAD không chữ ký, query rỗng, dùng document này khi canned ACL của bucket là `public-read` hoặc `public-read-write`. Gốc bucket và key kết thúc bằng `/` trả object index khi object đó cũng public-read. Key không có thì trả error document với status 404 khi object đó public-read. Redirect có body rỗng và header `Location`. Request có chữ ký hoặc presign vẫn đi REST API, nên ListObjects đã ký không đổi. ListObjects ẩn danh vẫn chạy khi query không rỗng, ví dụ `?list-type=2`. Không có điều kiện theo mã lỗi và không có trang HTML lỗi.
- **Notification**: `PUT`, `GET` và `DELETE /{bucket}?notification` lưu XML. Put bắt buộc `Content-MD5`. Get khi chưa có document trả `NotificationConfiguration` rỗng. Phần tử topic, queue, CloudFunction và EventBridge được lưu và trả lại. Không gửi sang SNS, SQS hay Lambda. `-notify-webhook` (hoặc `ZIO_NOTIFY_WEBHOOK`) là URL `http` hoặc `https` tùy chọn. Khi document đã lưu có một trong các phần tử đó, tạo hoặc xóa object thành công sẽ POST JSON `{"bucket","key","event"}`. POST hết hạn sau 2 giây, không thử lại. Bộ lọc event trong XML không được đọc. Webhook rỗng nghĩa là không gửi.
- **SSE-S3 và SSE-C**: PutObject với `x-amz-server-side-encryption: AES256` mã hóa payload bằng AES-256-CTR. Khóa 32 byte lấy từ `-sse-key` hoặc `ZIO_SSE_KEY` (base64 chuẩn hoặc 64 ký tự hex) và không ghi vào thư mục dữ liệu. Thiếu khóa thì từ chối SSE-S3. Mất khóa thì các object đó không đọc được. SSE-C dùng header algorithm, key và key-MD5 của khách. Khóa khách không được lưu. Object lưu MD5 của khóa và IV ngẫu nhiên. GetObject và HeadObject echo header SSE và, với SSE-C, bắt buộc đúng khóa. Range được giải mã. Content-MD5, ETag single-part và checksum là của plaintext. CopyObject giữ ciphertext nguồn. Copy đòi chế độ mã hóa khác là `NotImplemented`. Checksum trên CopyObject của object đã mã hóa là `NotImplemented`. Multipart và SSE-KMS là `NotImplemented`. Mã hóa mặc định của bucket (`?encryption`) không có. CRC của needle phát hiện ciphertext bị rách. Đó không phải authentication tag.
- **Lifecycle**: `PUT`, `GET` và `DELETE /{bucket}?lifecycle`. Put bắt buộc `Content-MD5`. Rule `Enabled` có thể đặt `Expiration/Days` và `AbortIncompleteMultipartUpload/DaysAfterInitiation`, kèm prefix từ `Filter/Prefix` hoặc `Prefix`. Tuổi tính từ `ModTime` của object, hoặc giờ tạo upload, cộng Days×24h. Không tính từ nửa đêm UTC. Tối đa 100 rule và 36500 ngày. Mọi rule Enabled khớp đều được áp. Rule Disabled được lưu và bỏ qua. `-lifecycle-interval` (hoặc `ZIO_LIFECYCLE_INTERVAL`, `0` = tắt) chạy rule trong tiến trình, kể cả một lần lúc khởi động. Expiration xóa object hiện tại. Không có version. Transition, expiration theo ngày, lọc tag và hành động noncurrent bị từ chối.

Versioning không nằm trong bản này. Version id và delete marker sẽ đổi Get, Delete, List và GC của mọi object, nên để batch sau.

CreateBucket, HeadBucket, DeleteBucket, ListBuckets và GetBucketLocation đã đủ cho client path-style cơ bản. `scripts/zprobe` sinh JSON loadtest cho ZProbe (403 không ký, GET soak có presign, SlowDown, PUT đè, Range). Presign hết hạn sau một giờ. ZProbe không tự ký request.

## Non-goals

Không làm: erasure coding, cụm replica, IAM/policy đầy đủ, versioning, SSE-KMS, mã hóa mặc định của bucket, SSE cho multipart, object lock, S3 Select, lifecycle transition, nén trong suốt. Không lưu grant list ngoài canned ACL. Không nhận ghi ẩn danh. Website routing không áp cho request đã ký. Gửi notification chỉ là webhook tùy chọn ở trên, không phải dịch vụ topic hay queue.

## Layout đĩa

Không one-file-per-object.

- `volume.dat` — volume 0, needle append-only: header 32 byte (magic, CRC32, size) + payload.
- `volume-000001.dat`, `volume-000002.dat`, … — volume sau khi `-volume-max-size` xoay. Mỗi needle là id volume, offset và độ dài.
- `meta.log` — journal metadata (object, ACL, tag, CORS, website, notification, lifecycle, chế độ SSE, MD5 khóa SSE-C, IV, và multipart) + index trong RAM sau khi replay. Khóa SSE-S3 và khóa khách SSE-C không nằm trong file này.

Thứ tự commit của PUT thành công: ghi needle → fsync volume → append meta → fsync meta → 200. Crash trước khi meta durable thì Get không thấy object, nên không trả body cụt. Needle đó là mồ côi cho đến `Store.GC`.

GC ghi file `.new` cho từng volume nó nén, cộng `meta.log.new`, rồi đổi tên qua `gc.phase` (`vol` rồi `meta`) để crash giữa chừng rollback hoặc roll forward lúc Open. Volume không có needle mồ côi được giữ nguyên. Xong thì không còn `.new`, `.bak` và file phase.

## Chạy

```powershell
go run ./cmd/zio -addr 127.0.0.1:9000 -data .\data -access-key zioadmin -secret-key zioadmin-secret -region us-east-1
```

Cặp `zioadmin` / `zioadmin-secret` chỉ là khóa demo. Đừng dùng cho dữ liệu thật.

Biến môi trường tương ứng: `ZIO_ADDR`, `ZIO_DATA_DIR`, `ZIO_ACCESS_KEY`, `ZIO_SECRET_KEY`, `ZIO_REGION`, `ZIO_RATE`, `ZIO_GC_INTERVAL`, `ZIO_UPLOAD_TTL`, `ZIO_VIRTUAL_HOST`, `ZIO_CORS`, `ZIO_VOLUME_MAX_SIZE`, `ZIO_LIFECYCLE_INTERVAL`, `ZIO_SSE_KEY`, `ZIO_NOTIFY_WEBHOOK`.

Mặc định: địa chỉ `127.0.0.1:9000`, region `us-east-1`, rate `0` (không giới hạn), GC interval `0` (không GC nền), upload TTL `0` (giữ multipart dở), virtual-host tự nhận, CORS `permissive`, trần volume `0` (tiếp tục ghi volume đang mở), lifecycle interval `0` (rule đã lưu không được áp), không có khóa SSE (request SSE-S3 bị từ chối), không có webhook (không gửi notification). Thư mục dữ liệu và cả hai khóa là bắt buộc.

```powershell
go run ./cmd/zio -addr 127.0.0.1:9000 -data .\data -access-key zioadmin -secret-key zioadmin-secret -region us-east-1 -gc-interval 1h
```

Client path-style (ví dụ rclone): endpoint `http://127.0.0.1:9000`, `force_path_style = true`, region trùng `-region`. Payload hash: `UNSIGNED-PAYLOAD`, SHA-256, `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`, `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`, hoặc `STREAMING-UNSIGNED-PAYLOAD-TRAILER`.

`GET /health` không cần chữ ký. `POST /zio/v1/gc` thì cần. Path đó được dành riêng, không phải key của bucket.

## Test

```powershell
go test ./...
```

Test dùng `t.TempDir()`, không phụ thuộc đồng hồ ngoài (skew và hạn presign tiêm `time.Time`). Gồm sign/verify, presign hết hạn / sai chữ ký, aws-chunked, chữ ký trailer, header checksum (CRC32, CRC32C, SHA-1, SHA-256, CRC64NVME), checksum composite, lấy lại checksum, ListParts (kể cả checksum từng part), ListMultipartUploads, CORS toàn cục và theo bucket, needle, meta, GC (kể cả `POST /zio/v1/gc` và nén nhiều volume), ETag multipart, min part 5 MiB, TTL upload rồi GC, httptest Put/Get/Head/Delete/List v1 và v2/Copy/UploadPartCopy/DeleteObjects/header điều kiện/health/metrics/virtual-host (kể cả bucket có dấu chấm), ACL canned (GET/HEAD/List ẩn danh khi `public-read`, còn lại cần SigV4), tag object và bucket, directive tag của CopyObject, multipart qua restart và qua nhiều volume, website (index, error document, redirect theo prefix), XML notification và webhook tùy chọn, lifecycle abort và expiration, SSE-S3 và SSE-C (kể cả range, restart và GC), và crash: cắt meta log sau khi needle đã ghi thì Get miss, GC không chạy lúc mở lại.

```powershell
go run ./scripts/zprobe -endpoint http://127.0.0.1:9000 -seed
```
