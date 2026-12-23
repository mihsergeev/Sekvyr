package main

// Блокировка конфига между процессами.
//
// Конфиг правят sekvyr add, rm и lang, а служба по нему пишет файлы. Без
// блокировки два add разом теряли приложения друг друга, а rm посреди круга
// службы не мешал ей записать файл убранного приложения заново.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// lockWait - сколько ждать соседа. Блокировку держат на время записи файлов,
// дольше - только enroll, пока панель отвечает (до 20 секунд).
var lockWait = 30 * time.Second

func lockPath(config string) string { return config + ".lock" }

// lockConfig берет блокировку и возвращает функцию, которая ее снимает.
//
// Файл отдельный: сам конфиг заменяется переименованием, и блокировка на нем
// осталась бы на прежнем файле. Там, где файл не завести (конфиг только для
// чтения, каталога нет вовсе, как в поде), блокировки нет: править такой
// конфиг некому.
func lockConfig(config string) (func(), error) {
	path := lockPath(config)
	for deadline := time.Now().Add(lockWait); ; time.Sleep(20 * time.Millisecond) {
		f, err := os.OpenFile(path, os.O_RDONLY|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
		if err != nil {
			return func() {}, nil
		}
		// Без ожидания внутри flock: остановленный сосед (kill -STOP) не
		// должен подвесить службу.
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			// Файл могли удалить, пока его ждали (enroll, снятие агента):
			// блокировка на удаленном никого не держит.
			mine, mineErr := f.Stat()
			now, nowErr := os.Lstat(path)
			if mineErr == nil && nowErr == nil && os.SameFile(mine, now) {
				return func() { f.Close() }, nil
			}
		}
		f.Close()
		if err != nil && !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			// Файловая система без flock.
			return func() {}, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf(tr("конфиг %s занят другим процессом sekvyr, повторите позже",
				"config %s is in use by another sekvyr process, try again later"), config)
		}
	}
}

// checkWritable - получится ли записать конфиг.
func checkWritable(path string) error {
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		return errors.New(tr("это каталог", "it is a directory"))
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	f.Close()
	return os.Remove(f.Name())
}
