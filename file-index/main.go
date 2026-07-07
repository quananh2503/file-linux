package main

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// --- 1. Định nghĩa cấu trúc Statx ---

const sys_STATX = 332

type statxTimestamp struct {
	Sec  int64
	Nsec uint32
	_    int32
}

type statx_t struct {
	Mask           uint32
	Blocksize      uint32
	Attributes     uint64
	Nlink          uint32
	Uid            uint32
	Gid            uint32
	Mode           uint16
	_              [1]uint16
	Ino            uint64
	Size           uint64
	Blocks         uint64
	AttributesMask uint64
	Atime          statxTimestamp
	Btime          statxTimestamp
	Ctime          statxTimestamp
	Mtime          statxTimestamp
	Rdev_major     uint32
	Rdev_minor     uint32
	Dev_major      uint32
	Dev_minor      uint32
	_              [14]uint64
}

// Gọi statx tương đối thông qua dirfd
func callStatx(dirfd int, relPath string, statxBuf *statx_t) error {
	pathBytes, err := syscall.BytePtrFromString(relPath)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall6(
		sys_STATX,
		uintptr(dirfd),
		uintptr(unsafe.Pointer(pathBytes)),
		0,
		0x7ff|0x800, // STATX_BASIC_STATS | STATX_BTIME
		uintptr(unsafe.Pointer(statxBuf)),
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

// --- 2. Hàm duyệt và trích xuất thông tin ---

func walk(dirFd int, currentPath string) {
	// Bỏ qua các thư mục hệ thống ảo của Linux
	if currentPath == "/proc" || currentPath == "/sys" || currentPath == "/dev" || currentPath == "/run" {
		return
	}

	buf := make([]byte, 4096)
	for {
		// Sử dụng hàm wrapper tiêu chuẩn của Go để đọc dirent sạch sẽ hơn
		n, err := syscall.ReadDirent(dirFd, buf)
		if err != nil || n <= 0 {
			break
		}

		// ParseDirent sẽ tự động phân tích bộ đệm nhị phân thành danh sách tên file
		_, _, names := syscall.ParseDirent(buf[:n], -1, nil)

		for _, name := range names {
			if name == "." || name == ".." {
				continue
			}

			fullPath := filepath.Join(currentPath, name)

			var st statx_t
			err := callStatx(dirFd, name, &st)
			if err != nil {
				continue
			}

			// Phân tích các thông tin cần thiết
			isDir := (st.Mode & syscall.S_IFMT) == syscall.S_IFDIR
			size := int64(st.Size)
			ext := filepath.Ext(name)

			atime := time.Unix(st.Atime.Sec, int64(st.Atime.Nsec))
			mtime := time.Unix(st.Mtime.Sec, int64(st.Mtime.Nsec))
			btime := mtime // Fallback
			if (st.Mask & 0x800) != 0 {
				btime = time.Unix(st.Btime.Sec, int64(st.Btime.Nsec))
			}

			isHidden := strings.HasPrefix(name, ".")
			isReadOnly := (st.Mode & 0222) == 0

			// In ra thông tin tệp tin thu thập được
			if !isDir {
				fmt.Printf("Path: %s\n", fullPath)
				fmt.Printf("  Tên: %s | Ext: %s | Size: %d bytes\n", name, ext, size)
				fmt.Printf("  Ngày tạo: %v | Ngày sửa: %v | Truy cập cuối: %v\n", btime, mtime, atime)
				fmt.Printf("  Attributes: ReadOnly=%v, Hidden=%v\n\n", isReadOnly, isHidden)


								// --- BẮT ĐẦU PHẦN TÍCH HỢP MỚI ---
				var content string
				if ext == ".docx" || ext == ".xlsx" || ext == ".pptx" {
					var err error
					content, err = extractOfficeContent(fullPath, ext)
					if err != nil {
						fmt.Printf("  [Nội dung]: Lỗi bóc tách (Có thể file đặt mật khẩu bảo vệ)\n\n")
					} else {
						// Hiển thị thử nghiệm 200 ký tự đầu tiên của nội dung trích xuất được
						preview := content
						if len(preview) > 200 {
							preview = preview[:200] + "..."
						}
						fmt.Printf("  [Nội dung]: %s\n\n", preview)
					}
				} else {
					fmt.Println() // Xuống dòng cho file thông thường
				}
			}

			// Nếu là thư mục, thực hiện đệ quy sâu xuống bằng openat
			if isDir {
				subFd, err := syscall.Openat(dirFd, name, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
				if err == nil {
					walk(subFd, fullPath)
					syscall.Close(subFd)
				}
			}
		}
	}
}

func main() {
	// Mở thư mục gốc '/' để bắt đầu duyệt
	rootFd, err := syscall.Open("./", syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		fmt.Println("Lỗi mở thư mục gốc:", err)
		return
	}
	defer syscall.Close(rootFd)

	walk(rootFd, "./")
}

// Hàm đọc và lọc lấy dữ liệu text bên trong các thẻ XML chỉ định
func extractXMLText(r io.Reader, targetTags []string) string {
	dec := xml.NewDecoder(r)
	var buf bytes.Buffer
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch el := tok.(type) {
		case xml.StartElement:
			for _, target := range targetTags {
				if el.Name.Local == target {
					var s string
					// DecodeElement sẽ tự động lấy chuỗi văn bản nằm giữa thẻ đóng/mở
					if err := dec.DecodeElement(&s, &el); err == nil {
						buf.WriteString(s + " ")
					}
					break
				}
			}
		}
	}
	return strings.TrimSpace(buf.String())
}

// Hàm chính để mở zip và trích xuất nội dung theo định dạng file Microsoft
func extractOfficeContent(filePath string, ext string) (string, error) {
	reader, err := zip.OpenReader(filePath)
	if err != nil {
		return "", err // Trả về lỗi nếu file bị hỏng hoặc có mật khẩu bảo vệ
	}
	defer reader.Close()

	var collectedText []string

	for _, file := range reader.File {
		// 1. Đối với Word (.docx): Nội dung nằm trong word/document.xml (thẻ <w:t>)
		if ext == ".docx" && file.Name == "word/document.xml" {
			rc, err := file.Open()
			if err != nil {
				return "", err
			}
			text := extractXMLText(rc, []string{"t"})
			rc.Close()
			return text, nil
		}

		// 2. Đối với Excel (.xlsx): Các chuỗi ký tự nằm trong xl/sharedStrings.xml (thẻ <t>)
		if ext == ".xlsx" && file.Name == "xl/sharedStrings.xml" {
			rc, err := file.Open()
			if err != nil {
				return "", err
			}
			text := extractXMLText(rc, []string{"t"})
			rc.Close()
			return text, nil
		}

		// 3. Đối với PowerPoint (.pptx): Nội dung nằm trong các slide riêng lẻ ppt/slides/slide*.xml (thẻ <a:t>)
		if ext == ".pptx" && strings.HasPrefix(file.Name, "ppt/slides/slide") && strings.HasSuffix(file.Name, ".xml") {
			rc, err := file.Open()
			if err == nil {
				text := extractXMLText(rc, []string{"t"})
				if text != "" {
					collectedText = append(collectedText, text)
				}
				rc.Close()
			}
		}
	}

	if len(collectedText) > 0 {
		return strings.Join(collectedText, " "), nil
	}
	return "", nil
}