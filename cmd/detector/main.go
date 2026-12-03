package main

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"file-integrity-monitor/notifier"
	"file-integrity-monitor/store"
)

type Change struct {
	Type string `json:"type"`
	Path string `json:"path"`
}

func scanFolder(folder string) (map[string]string, error) {
	info, err := os.Stat(folder)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s must be a folder", folder)
	}

	files := make(map[string]string)

	err = filepath.WalkDir(folder, func(
		path string,
		entry fs.DirEntry,
		walkErr error,
	) error {
		if walkErr != nil {
			return walkErr
		}

		if !entry.Type().IsRegular() {
			return nil
		}

		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}

		relativePath, err := filepath.Rel(folder, path)
		if err != nil {
			return err
		}

		hash := sha256.Sum256(content)
		files[filepath.ToSlash(relativePath)] = fmt.Sprintf("%x", hash)

		return nil
	})

	if err != nil {
		return nil, err
	}

	return files, nil
}

func detectChanges(previous, current map[string]string) []Change {
	var changes []Change

	for path, currentHash := range current {
		previousHash, existed := previous[path]

		if !existed {
			changes = append(changes, Change{Type: "ADDED", Path: path})
		} else if previousHash != currentHash {
			changes = append(changes, Change{Type: "EDITED", Path: path})
		}
	}

	for path := range previous {
		if _, exists := current[path]; !exists {
			changes = append(changes, Change{Type: "DELETED", Path: path})
		}
	}

	return changes
}

func main() {
	db, err := store.Open(store.DefaultPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Unable to open history database:", err)
		os.Exit(1)
	}
	defer db.Close()

	// If "history" was passed, print saved changes and exit
	if len(os.Args) == 2 && os.Args[1] == "history" {
		records, err := db.History()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Unable to read history:", err)
			return
		}

		if len(records) == 0 {
			fmt.Println("No changes recorded yet.")
		}

		// Display each saved timestamp in local time
		for _, record := range records {
			fmt.Printf("[%s] %s: %s\n",
				record.DetectedAt.Local().Format("2006-01-02 15:04:05 MST"), //Go uses a fixed referenece data to define the format
				record.Type,
				record.Path,
			)
		}
		return
	}

	const folder = "test_files"

	previous, err := scanFolder(folder)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Unable to start monitoring:", err)
		os.Exit(1)
	}

	fmt.Printf("Monitoring %s with %d starting files.\n", folder, len(previous))
	fmt.Println("Checking every 2 seconds. Press Ctrl+C to stop.")

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		current, err := scanFolder(folder)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Scan failed. Will retry:", err)
			continue
		}

		changes := detectChanges(previous, current)

		if len(changes) > 0 {
			savedChanges := make([]store.Change, len(changes)) //Convert the detected changes to the type the store accepts
			for i, change := range changes {
				savedChanges[i] = store.Change{Type: change.Type, Path: change.Path}
			}
			// Save the batch before updating the previous scan snapshot
			if err := db.Record(savedChanges); err != nil {
				fmt.Fprintln(os.Stderr, "Unable to save changes:", err)
				continue // Keep the previous snapshot for the next scan
			}
		}

		for _, change := range changes {
			fmt.Printf(
				"[%s] %s: %s\n",
				time.Now().Format("15:04:05"),
				change.Type,
				change.Path,
			)
		}

		if len(changes) > 0 {
			alerts := make([]notifier.Change, len(changes))
			for i, c := range changes {
				alerts[i] = notifier.Change{Type: c.Type, Path: c.Path}
			}
			go func() {
				if err := notifier.NotifyChanges(alerts); err != nil {
					fmt.Fprintln(os.Stderr, "Notification failed:", err)
				}
			}()
		}

		previous = current
	}
}
