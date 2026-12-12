# DarkTool Engine (App máy tính)

Chương trình chạy trên máy bạn để cắt, chuyển định dạng và nén video bằng FFmpeg.
Trang DarkTool gửi lệnh tới đây qua `ws://localhost:8765/ws`, App làm việc và trả tiến trình về trang.

## Yêu cầu
- Windows 10/11, Python 3.10 trở lên
- FFmpeg trong PATH: `winget install Gyan.FFmpeg` (mở lại PowerShell sau khi cài)

## Chạy từ mã nguồn
```
pip install -r requirements.txt
python server.py
```
Cửa sổ hiện mã PIN 6 số. Nhập mã đó trong trang DarkTool (mục App máy tính) để ghép đôi.
Kiểm tra máy: mở `http://127.0.0.1:8765/health`.

## Đóng gói thành DarkTool-Engine.exe
Chạy `build_exe.bat` trong thư mục này. File kết quả nằm ở `dist\DarkTool-Engine.exe`.

## Cấu hình (biến môi trường, tùy chọn)
- `DARKTOOL_ROOTS`: các thư mục được phép đọc/ghi, cách nhau bằng dấu `;`. Mặc định: Videos, Downloads, Pictures, Desktop, Documents trong thư mục người dùng.
- `DARKTOOL_PORT`: cổng (mặc định 8765).
- `DARKTOOL_ORIGINS`: thêm origin được phép, cách nhau bằng dấu `,`.

## Bảo mật
- Chỉ lắng nghe trên `127.0.0.1`, không mở ra mạng.
- Chỉ nhận kết nối từ `https://darktoolvn.onrender.com` và `localhost`.
- Mã PIN đổi mỗi lần mở App. Nhập sai 5 lần sẽ khóa 60 giây.
- Chỉ đọc file trong thư mục được phép. Không chạy lệnh shell: FFmpeg được gọi với danh sách tham số cố định.
- Không ghi đè file đầu ra nếu không bật "Ghi đè". Khi hủy, file dở dang do App tạo sẽ bị xóa.

## Giao thức (tóm tắt)
Gửi (JSON): `{"type":"pair","pin":"123456"}`, `{"type":"auth","token":"..."}`,
`{"type":"job","action":"ffmpeg.cut|ffmpeg.convert|ffmpeg.compress|sysinfo","params":{...}}`,
`{"type":"cancel","job_id":"..."}`, `{"type":"prioritize","job_id":"..."}`, `{"type":"list"}`, `{"type":"ping","t":0}`.

Nhận: `hello`, `paired`, `job_added`, `job_update` (status, progress, message, logs), `job_list`, `error` (code, message), `pong`.

## Kiểm thử
- Lõi (không cần FastAPI): `python -m unittest -v test_core` (cần ffmpeg để chạy các test có video).
- Chưa có: tạo video AI, theo dõi thư mục tự động, phụ đề, tăng độ phân giải, tách giọng. Sẽ làm ở đợt sau.
