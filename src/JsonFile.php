<?php

namespace dokuwiki\plugin\oidcprovider\src;

/**
 * A small JSON document on disk with safe concurrent updates.
 *
 * Writes are serialised with an exclusive lock on a side file and replace the JSON atomically
 * (temp file + rename), so readers never see a half-written file and concurrent writers can't
 * lose each other's changes.
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class JsonFile
{
    /** @var string */
    protected $file;

    /** @var callable(string,string):bool writes a file privately and atomically */
    protected $writer;

    public function __construct(string $file, callable $writer)
    {
        $this->file = $file;
        $this->writer = $writer;
    }

    /**
     * The document, or [] if the file doesn't exist yet. Throws if it is corrupt.
     */
    public function read(): array
    {
        if (!is_file($this->file)) return [];
        $data = json_decode((string)file_get_contents($this->file), true);
        if (!is_array($data)) throw new \RuntimeException(basename($this->file) . ' is unreadable');
        return $data;
    }

    /**
     * Locked read-modify-write. The callback gets the current document and returns the new one.
     *
     * @param callable(array):array $change
     */
    public function modify(callable $change): void
    {
        $mask = umask(0077);
        $lock = fopen($this->file . '.lock', 'c');
        umask($mask);
        if ($lock === false || !flock($lock, LOCK_EX)) {
            throw new \RuntimeException('Could not lock ' . basename($this->file));
        }
        try {
            $json = json_encode($change($this->read()),
                JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            if (!($this->writer)($this->file, $json)) {
                throw new \RuntimeException('Could not write ' . basename($this->file));
            }
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }
}
