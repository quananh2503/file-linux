package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// --- 1. Định nghĩa cấu trúc Statx truy vấn thuộc tính file ---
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
	_              [18]uint64
}

func callStatx(path string, statxBuf *statx_t) error {
	pathBytes, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	atFDCWD := -100 // Định nghĩa biến có dấu tránh lỗi biên dịch trên hệ thống 32/64-bit
	_, _, errno := syscall.Syscall6(
		sys_STATX,
		uintptr(atFDCWD),
		uintptr(unsafe.Pointer(pathBytes)),
		0,
		0x7ff|0x800,
		uintptr(unsafe.Pointer(statxBuf)),
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

// --- 2. Bộ giám sát hệ thống tệp tin rút gọn ---
type TreeWatcher struct {
	fd       int
	wdToPath map[int]string // Ánh xạ từ Watch Descriptor (ID) sang đường dẫn thư mục
}

func NewTreeWatcher() (*TreeWatcher, error) {
	fd, err := syscall.InotifyInit()
	if err != nil {
		return nil, err
	}
	return &TreeWatcher{
		fd:       fd,
		wdToPath: make(map[int]string),
	}, nil
}

// Đăng ký thư mục đơn lẻ vào inotify
func (tw *TreeWatcher) AddWatch(path string) error {
	// Chỉ lắng nghe các sự kiện cơ bản: Tạo mới, Xóa, Ghi xong, Di chuyển đi, Di chuyển đến
	mask := syscall.IN_CREATE | syscall.IN_DELETE | syscall.IN_CLOSE_WRITE | syscall.IN_MOVED_FROM | syscall.IN_MOVED_TO
	wd, err := syscall.InotifyAddWatch(tw.fd, path, uint32(mask))
	if err != nil {
		return err
	}
	tw.wdToPath[wd] = path
	return nil
}

// Đăng ký đệ quy toàn bộ thư mục con
func (tw *TreeWatcher) AddWatchRecursive(root string) error {
	return filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return nil
		}
		return tw.AddWatch(path)
	})
}

func (tw *TreeWatcher) Start() {
	buf := make([]byte, 4096)

	fmt.Println("Đang lắng nghe sự thay đổi của cây thư mục...")
	for {
		n, err := syscall.Read(tw.fd, buf)
		if err != nil {
			fmt.Println("Lỗi đọc sự kiện inotify:", err)
			break
		}

		offset := 0
		for offset < n {
			if offset+syscall.SizeofInotifyEvent > n {
				break
			}

			event := (*syscall.InotifyEvent)(unsafe.Pointer(&buf[offset]))

			var name string
			if event.Len > 0 {
				nameBytes := buf[offset+syscall.SizeofInotifyEvent : offset+syscall.SizeofInotifyEvent+int(event.Len)]
				name = strings.TrimRight(string(nameBytes), "\x00")
			}

			parentPath := tw.wdToPath[int(event.Wd)]
			fullPath := filepath.Join(parentPath, name)

			tw.handleEvent(event.Mask, fullPath, name)

			offset += syscall.SizeofInotifyEvent + int(event.Len)
		}
	}
}

// --- 3. Logic xử lý sự kiện tinh gọn ---
func (tw *TreeWatcher) handleEvent(mask uint32, fullPath string, name string) {
	isDir := (mask & syscall.IN_ISDIR) != 0

	// Nhóm 1: Sự kiện XÓA (Xóa trực tiếp hoặc Di chuyển tệp/thư mục đi nơi khác)
	if (mask & (syscall.IN_DELETE | syscall.IN_MOVED_FROM)) != 0 {
		fmt.Printf("[XÓA CHỈ MỤC] %s: %s\n\n", mapType(isDir), fullPath)
		// TODO: Thực hiện SQL: DELETE FROM files WHERE full_path = ?
		return
	}

	// Nhóm 2: Sự kiện THÊM MỚI / SỬA ĐỔI / DI CHUYỂN ĐẾN
	if (mask & (syscall.IN_CREATE | syscall.IN_CLOSE_WRITE | syscall.IN_MOVED_TO)) != 0 {
		if isDir {
			// Nếu thư mục con được tạo hoặc di chuyển đến -> Đăng ký đệ quy giám sát thư mục đó ngay
			_ = tw.AddWatchRecursive(fullPath)
			fmt.Printf("[GIÁM SÁT MỚI] Thư mục: %s\n\n", fullPath)
			return
		}

		// Nếu là tệp tin thường, thực hiện đọc thuộc tính mới nhất để cập nhật CSDL
		var st statx_t
		err := callStatx(fullPath, &st)
		if err != nil {
			return // Bỏ qua nếu là file tạm thời của hệ thống đã tự biến mất
		}

		size := int64(st.Size)
		mtime := time.Unix(st.Mtime.Sec, int64(st.Mtime.Nsec))
		btime := mtime
		if (st.Mask & 0x800) != 0 {
			btime = time.Unix(st.Btime.Sec, int64(st.Btime.Nsec))
		}
		isReadOnly := (st.Mode & 0222) == 0
		isHidden := strings.HasPrefix(name, ".")

		fmt.Printf("[CẬP NHẬT CHỈ MỤC] File: %s\n", fullPath)
		fmt.Printf("  Size: %d bytes | Created: %v | Modified: %v\n", size, btime, mtime)
		fmt.Printf("  Attributes: ReadOnly=%v, Hidden=%v\n\n", isReadOnly, isHidden)
		// TODO: Thực hiện SQL: INSERT INTO files (...) VALUES (...) ON CONFLICT(...) DO UPDATE SET...
	}
}

func mapType(isDir bool) string {
	if isDir {
		return "Thư mục"
	}
	return "Tệp tin"
}

func main() {
	watcher, err := NewTreeWatcher()
	if err != nil {
		fmt.Println("Lỗi khởi tạo watcher:", err)
		return
	}

	testDir := "./test_watch"
	err = watcher.AddWatchRecursive(testDir)
	if err != nil {
		fmt.Printf("Vui lòng tạo thư mục '%s' trước khi chạy thử nghiệm. Lỗi: %v\n", testDir, err)
		return
	}

	watcher.Start()
}