package main

import (
	"archive/zip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type autoBackupSettings struct {
	Enabled       bool   `json:"enabled"`
	Dir           string `json:"dir,omitempty"`
	IntervalHours int    `json:"intervalHours,omitempty"`
	KeepCount     int    `json:"keepCount,omitempty"`
}

type bundleManifest struct {
	Format        string            `json:"format"`
	CreatedAt     int64             `json:"createdAt"`
	ServerVersion string            `json:"serverVersion"`
	Revision      int64             `json:"revision"`
	Files         map[string]string `json:"files"`
}

var allowedBundleFiles = map[string]bool{
	"data/homeproxy.sqlite": true,
	"data/vault.key":        true,
	"data/reality.key":      true,
	"keys/admin-token.txt":  true,
	"tls/cert.pem":          true,
	"tls/key.pem":           true,
	"server.json":           true,
	"manifest.json":         true,
}

type autoBackupManager struct {
	s *server

	mu           sync.Mutex
	cancel       context.CancelFunc
	lastBackupAt int64
	lastFile     string
	lastError    string
}

func newAutoBackupManager(s *server) *autoBackupManager {
	return &autoBackupManager{s: s}
}

func (m *autoBackupManager) start(parent context.Context) {
	if m == nil || m.s.cfg.LoopbackDev {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	m.mu.Lock()
	m.cancel = cancel
	m.mu.Unlock()

	go func() {
		// Let startup settle first.
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}
		m.maybeRun()
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.maybeRun()
			}
		}
	}()
}

func (m *autoBackupManager) stop() {
	if m == nil {
		return
	}
	m.mu.Lock()
	cancel := m.cancel
	m.cancel = nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (m *autoBackupManager) status() (lastAt int64, lastFile, lastErr string) {
	if m == nil {
		return 0, "", ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastBackupAt, m.lastFile, m.lastError
}

func (m *autoBackupManager) maybeRun() {
	cfg := m.s.autoBackupSnapshot()
	if !cfg.Enabled || strings.TrimSpace(cfg.Dir) == "" {
		return
	}
	interval := cfg.IntervalHours
	if interval <= 0 {
		interval = 24
	}
	latestTime := latestAutoBackupTime(cfg.Dir)
	m.mu.Lock()
	if m.lastBackupAt > latestTime {
		latestTime = m.lastBackupAt
	}
	m.mu.Unlock()

	if latestTime > 0 && time.Since(time.Unix(latestTime, 0)) < time.Duration(interval)*time.Hour {
		return
	}
	_, _ = m.runNow()
}

func (m *autoBackupManager) runNow() (string, error) {
	cfg := m.s.autoBackupSnapshot()
	dir := strings.TrimSpace(cfg.Dir)
	if dir == "" {
		err := errors.New("не выбрана папка для автобэкапа")
		m.mu.Lock()
		m.lastError = err.Error()
		m.mu.Unlock()
		return "", err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		m.mu.Lock()
		m.lastError = err.Error()
		m.mu.Unlock()
		return "", err
	}
	name := "homeproxy-auto-" + time.Now().UTC().Format("20060102-150405") + ".hpbackup"
	dest := filepath.Join(dir, name)
	if _, err := createPortableBundle(m.s, dest); err != nil {
		m.mu.Lock()
		m.lastError = err.Error()
		m.mu.Unlock()
		return "", err
	}
	keep := cfg.KeepCount
	if keep <= 0 {
		keep = 7
	}
	_ = pruneAutoBackups(dir, keep)

	m.mu.Lock()
	m.lastBackupAt = time.Now().Unix()
	m.lastFile = dest
	m.lastError = ""
	m.mu.Unlock()
	return dest, nil
}

func latestAutoBackupTime(dir string) int64 {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	var latest int64
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "homeproxy-auto-") || !strings.HasSuffix(e.Name(), ".hpbackup") {
			continue
		}
		if info, err := e.Info(); err == nil {
			t := info.ModTime().Unix()
			if t > latest {
				latest = t
			}
		}
	}
	return latest
}

func pruneAutoBackups(dir string, keep int) error {
	if keep <= 0 {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	type item struct {
		name  string
		mtime int64
	}
	var files []item
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "homeproxy-auto-") || !strings.HasSuffix(e.Name(), ".hpbackup") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, item{name: e.Name(), mtime: info.ModTime().UnixNano()})
	}
	if len(files) <= keep {
		return nil
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].mtime == files[j].mtime {
			return files[i].name > files[j].name
		}
		return files[i].mtime > files[j].mtime
	})
	for _, stale := range files[keep:] {
		_ = os.Remove(filepath.Join(dir, stale.name))
	}
	return nil
}

func createPortableBundle(s *server, destPath string) (bundleManifest, error) {
	if err := os.MkdirAll(filepath.Dir(destPath), 0700); err != nil {
		return bundleManifest{}, err
	}

	s.cfgMu.RLock()
	cfg := s.cfg
	cfgPath := s.cfgPath
	s.cfgMu.RUnlock()

	tmpDir, err := os.MkdirTemp("", "hp-bundle-*")
	if err != nil {
		return bundleManifest{}, err
	}
	defer os.RemoveAll(tmpDir)

	sqliteSnap := filepath.Join(tmpDir, "homeproxy.sqlite")
	s.write.Lock()
	err = affectedBackup(s.db, sqliteSnap)
	var rev int64
	if err == nil {
		rev, err = revision(s.db)
	}
	s.write.Unlock()
	if err != nil {
		return bundleManifest{}, err
	}

	sources := []struct {
		arcPath string
		srcPath string
		req     bool
	}{
		{"data/homeproxy.sqlite", sqliteSnap, true},
		{"data/vault.key", cfg.KeyFile, true},
		{"data/reality.key", cfg.RealityKeyFile, true},
		{"keys/admin-token.txt", cfg.AdminTokenFile, false},
		{"tls/cert.pem", cfg.CertFile, false},
		{"tls/key.pem", cfg.TLSKeyFile, false},
		{"server.json", cfgPath, false},
	}

	tmpZip, err := os.CreateTemp(filepath.Dir(destPath), ".hpbackup-*")
	if err != nil {
		return bundleManifest{}, err
	}
	tmpZipPath := tmpZip.Name()
	cleanupZip := true
	defer func() {
		if cleanupZip {
			tmpZip.Close()
			os.Remove(tmpZipPath)
		}
	}()

	zw := zip.NewWriter(tmpZip)
	manifest := bundleManifest{
		Format:        "homeproxy-bundle-v1",
		CreatedAt:     time.Now().Unix(),
		ServerVersion: releaseVersion,
		Revision:      rev,
		Files:         make(map[string]string),
	}

	for _, src := range sources {
		if strings.TrimSpace(src.srcPath) == "" {
			if src.req {
				return bundleManifest{}, fmt.Errorf("отсутствует обязательный путь %s", src.arcPath)
			}
			continue
		}
		raw, readErr := os.ReadFile(src.srcPath)
		if readErr != nil {
			if errors.Is(readErr, os.ErrNotExist) && !src.req {
				continue
			}
			return bundleManifest{}, readErr
		}
		sum := sha256.Sum256(raw)
		manifest.Files[src.arcPath] = hex.EncodeToString(sum[:])

		fw, err := zw.Create(src.arcPath)
		if err != nil {
			return bundleManifest{}, err
		}
		if _, err := fw.Write(raw); err != nil {
			return bundleManifest{}, err
		}
	}

	manifestRaw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return bundleManifest{}, err
	}
	manifestRaw = append(manifestRaw, '\n')
	mw, err := zw.Create("manifest.json")
	if err != nil {
		return bundleManifest{}, err
	}
	if _, err := mw.Write(manifestRaw); err != nil {
		return bundleManifest{}, err
	}

	if err := zw.Close(); err != nil {
		return bundleManifest{}, err
	}
	if err := tmpZip.Chmod(0600); err != nil {
		return bundleManifest{}, err
	}
	if err := tmpZip.Close(); err != nil {
		return bundleManifest{}, err
	}
	if err := os.Rename(tmpZipPath, destPath); err != nil {
		return bundleManifest{}, err
	}
	cleanupZip = false
	return manifest, nil
}

func restorePortableBundle(cfgPath string, cfg settings, bundlePath string) error {
	zr, err := zip.OpenReader(bundlePath)
	if err != nil {
		return fmt.Errorf("не удалось открыть архив бэкапа: %w", err)
	}
	defer zr.Close()

	stageDir, err := os.MkdirTemp("", "hp-restore-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stageDir)

	staged := make(map[string][]byte)
	const maxEntrySize = 256 << 20
	for _, f := range zr.File {
		name := filepath.ToSlash(f.Name)
		if f.FileInfo().IsDir() {
			continue
		}
		if strings.HasPrefix(name, "/") || strings.Contains(name, "..") || strings.Contains(name, "\\") || !allowedBundleFiles[name] {
			return fmt.Errorf("недопустимый файл в архиве бэкапа: %s", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		data, err := io.ReadAll(io.LimitReader(rc, maxEntrySize+1))
		rc.Close()
		if err != nil {
			return err
		}
		if int64(len(data)) > maxEntrySize {
			return fmt.Errorf("файл %s превышает допустимый размер", name)
		}
		staged[name] = data
	}

	manifestRaw, ok := staged["manifest.json"]
	if !ok {
		return errors.New("в архиве отсутствует manifest.json")
	}
	var manifest bundleManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil || manifest.Format != "homeproxy-bundle-v1" {
		return errors.New("неподдерживаемый формат архива бэкапа")
	}
	for _, reqName := range []string{"data/homeproxy.sqlite", "data/vault.key", "data/reality.key"} {
		if _, ok := staged[reqName]; !ok {
			return fmt.Errorf("в архиве отсутствует обязательный файл %s", reqName)
		}
		if _, ok := manifest.Files[reqName]; !ok {
			return fmt.Errorf("manifest.json не содержит контрольную сумму для %s", reqName)
		}
	}
	for name, expectedHash := range manifest.Files {
		data, ok := staged[name]
		if !ok {
			return fmt.Errorf("в архиве отсутствует заявленный файл %s", name)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != expectedHash {
			return fmt.Errorf("контрольная сумма файла %s не совпадает", name)
		}
	}

	// Verify SQLite integrity & key compatibility inside stage dir BEFORE overwriting anything.
	stageDBPath := filepath.Join(stageDir, "homeproxy.sqlite")
	if err := os.WriteFile(stageDBPath, staged["data/homeproxy.sqlite"], 0600); err != nil {
		return err
	}
	vaultKey := staged["data/vault.key"]
	if len(vaultKey) != 32 {
		return errors.New("некорректный vault.key в архиве")
	}
	block, err := aes.NewCipher(vaultKey)
	if err != nil {
		return err
	}
	secrets, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return err
	}
	db, err := openStore(stageDBPath)
	if err != nil {
		return fmt.Errorf("повреждённая база SQLite в бэкапе: %w", err)
	}
	if err := validateBackup(db, secrets); err != nil {
		db.Close()
		return err
	}
	if err := checkpoint(db); err != nil {
		db.Close()
		return err
	}
	if err := db.Close(); err != nil {
		return err
	}
	verifiedDBBytes, err := os.ReadFile(stageDBPath)
	if err != nil {
		return err
	}

	// Preserve existing files before replacement.
	preDir := filepath.Join(filepath.Dir(cfg.Database), "pre-restore-"+time.Now().UTC().Format("20060102T150405"))
	_ = os.MkdirAll(preDir, 0700)
	backupExisting := func(path, name string) {
		if path == "" {
			return
		}
		if raw, err := os.ReadFile(path); err == nil {
			_ = os.WriteFile(filepath.Join(preDir, name), raw, 0600)
		}
	}
	backupExisting(cfg.Database, "homeproxy.sqlite")
	backupExisting(cfg.KeyFile, "vault.key")
	backupExisting(cfg.RealityKeyFile, "reality.key")
	backupExisting(cfg.AdminTokenFile, "admin-token.txt")
	backupExisting(cfgPath, "server.json")

	// Clear old WAL/SHM sidecar files before replacing DB.
	_ = os.Remove(cfg.Database + "-wal")
	_ = os.Remove(cfg.Database + "-shm")

	writeTarget := func(target string, data []byte) error {
		if strings.TrimSpace(target) == "" {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		tmp, err := os.CreateTemp(filepath.Dir(target), ".restore-*")
		if err != nil {
			return err
		}
		tmpPath := tmp.Name()
		defer os.Remove(tmpPath)
		if _, err := tmp.Write(data); err != nil {
			tmp.Close()
			return err
		}
		if err := tmp.Chmod(0600); err != nil {
			tmp.Close()
			return err
		}
		if err := tmp.Close(); err != nil {
			return err
		}
		return os.Rename(tmpPath, target)
	}

	if err := writeTarget(cfg.Database, verifiedDBBytes); err != nil {
		return err
	}
	if err := writeTarget(cfg.KeyFile, staged["data/vault.key"]); err != nil {
		return err
	}
	if err := writeTarget(cfg.RealityKeyFile, staged["data/reality.key"]); err != nil {
		return err
	}
	if data, ok := staged["keys/admin-token.txt"]; ok {
		if err := writeTarget(cfg.AdminTokenFile, data); err != nil {
			return err
		}
	}
	if certData, ok := staged["tls/cert.pem"]; ok {
		if keyData, ok2 := staged["tls/key.pem"]; ok2 {
			_ = writeTarget(cfg.CertFile, certData)
			_ = writeTarget(cfg.TLSKeyFile, keyData)
		}
	}
	if cfgRaw, ok := staged["server.json"]; ok && cfgPath != "" {
		_ = writeTarget(cfgPath, cfgRaw)
	}

	if !cfg.LoopbackDev && cfg.CertFile != "" && cfg.TLSKeyFile != "" {
		_ = ensurePortableTLSSAN(cfg.CertFile, cfg.TLSKeyFile, []string{cfg.TunnelHost})
	}
	return nil
}

func (s *server) autoBackupSnapshot() autoBackupSettings {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	if s.cfg.AutoBackup == nil {
		return autoBackupSettings{IntervalHours: 24, KeepCount: 7}
	}
	cp := *s.cfg.AutoBackup
	if cp.IntervalHours <= 0 {
		cp.IntervalHours = 24
	}
	if cp.KeepCount <= 0 {
		cp.KeepCount = 7
	}
	return cp
}

func (s *server) backupBundleHandler(w http.ResponseWriter, r *http.Request) {
	var in struct {
		TargetPath string `json:"targetPath"`
	}
	if r.ContentLength > 0 {
		if !decode(w, r, &in) {
			return
		}
	}

	s.cfgMu.RLock()
	dbPath := s.cfg.Database
	s.cfgMu.RUnlock()

	var dest string
	var fileName string
	if trimmed := strings.TrimSpace(in.TargetPath); trimmed != "" {
		if !strings.HasSuffix(strings.ToLower(trimmed), ".hpbackup") {
			trimmed += ".hpbackup"
		}
		dest = trimmed
		fileName = filepath.Base(dest)
	} else {
		dir := filepath.Join(filepath.Dir(dbPath), "backups")
		fileName = "homeproxy-bundle-" + time.Now().UTC().Format("20060102-150405") + ".hpbackup"
		dest = filepath.Join(dir, fileName)
	}

	manifest, err := createPortableBundle(s, dest)
	if report(w, err) {
		return
	}
	var size int64
	if info, err := os.Stat(dest); err == nil {
		size = info.Size()
	}
	send(w, 201, obj{
		"file":     fileName,
		"path":     dest,
		"size":     size,
		"revision": manifest.Revision,
	})
}

func (s *server) downloadBackupBundle(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.URL.Query().Get("file"))
	if name == "" || filepath.Base(name) != name ||
		!strings.HasPrefix(name, "homeproxy-bundle-") || !strings.HasSuffix(name, ".hpbackup") {
		fail(w, 400, "invalid_backup_file")
		return
	}
	s.cfgMu.RLock()
	dbPath := s.cfg.Database
	s.cfgMu.RUnlock()
	path := filepath.Join(filepath.Dir(dbPath), "backups", name)
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fail(w, 404, "not_found")
			return
		}
		internal(w, err)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		fail(w, 404, "not_found")
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	http.ServeContent(w, r, name, info.ModTime(), f)
}

func (s *server) getAutoBackup(w http.ResponseWriter, _ *http.Request) {
	cfg := s.autoBackupSnapshot()
	lastAt, lastFile, lastErr := s.backupMgr.status()
	send(w, 200, obj{
		"enabled":       cfg.Enabled,
		"dir":           cfg.Dir,
		"intervalHours": cfg.IntervalHours,
		"keepCount":     cfg.KeepCount,
		"lastBackupAt":  lastAt,
		"lastFile":      lastFile,
		"lastError":     lastErr,
	})
}

func (s *server) putAutoBackup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled       bool   `json:"enabled"`
		Dir           string `json:"dir"`
		IntervalHours int    `json:"intervalHours"`
		KeepCount     int    `json:"keepCount"`
	}
	if !decode(w, r, &in) {
		return
	}
	dir := strings.TrimSpace(in.Dir)
	if in.Enabled && dir == "" {
		fail(w, 400, "invalid_autobackup_dir")
		return
	}
	if in.IntervalHours <= 0 {
		in.IntervalHours = 24
	} else if in.IntervalHours > 24*30 {
		in.IntervalHours = 24 * 30
	}
	if in.KeepCount <= 0 {
		in.KeepCount = 7
	} else if in.KeepCount > 100 {
		in.KeepCount = 100
	}

	next := autoBackupSettings{
		Enabled:       in.Enabled,
		Dir:           dir,
		IntervalHours: in.IntervalHours,
		KeepCount:     in.KeepCount,
	}

	s.write.Lock()
	if s.cfgPath != "" {
		if err := saveServerConfig(s.cfgPath, func(raw map[string]any) error {
			raw["autoBackup"] = next
			return nil
		}); err != nil {
			s.write.Unlock()
			internal(w, err)
			return
		}
	}
	s.cfgMu.Lock()
	s.cfg.AutoBackup = &next
	s.cfgMu.Unlock()
	s.write.Unlock()

	s.getAutoBackup(w, r)
}

func (s *server) runAutoBackupHandler(w http.ResponseWriter, _ *http.Request) {
	path, err := s.backupMgr.runNow()
	if err != nil {
		fail(w, 400, "autobackup_failed")
		return
	}
	lastAt, lastFile, lastErr := s.backupMgr.status()
	send(w, 201, obj{
		"file":         filepath.Base(path),
		"path":         path,
		"lastBackupAt": lastAt,
		"lastFile":     lastFile,
		"lastError":    lastErr,
	})
}
