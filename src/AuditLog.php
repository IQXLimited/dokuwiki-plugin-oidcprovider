<?php

namespace dokuwiki\plugin\oidcprovider\src;

/**
 * Sign-in audit log: one JSON object per line in <data folder>/audit.log.
 *
 * Rotates to audit.log.1 at about 1 MB, so it never grows without bound.
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class AuditLog
{
    public const MAX_BYTES = 1048576;

    /** @var string */
    protected $file;

    public function __construct(string $dataDir)
    {
        $this->file = rtrim($dataDir, '/') . '/audit.log';
    }

    /**
     * Record an event.
     *
     * @param string $event  e.g. signin, denied, error
     * @param array  $fields user, client, client_name, ip, detail …
     */
    public function add(string $event, array $fields): void
    {
        $line = json_encode(['time' => time(), 'event' => $event] + $fields,
                JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
        if (@filesize($this->file) > self::MAX_BYTES) {
            @rename($this->file, $this->file . '.1');
        }
        $new = !is_file($this->file);
        @file_put_contents($this->file, $line, FILE_APPEND | LOCK_EX);
        if ($new) @chmod($this->file, 0600);
    }

    /**
     * All events since a time, from the current and the previous (rotated) log, newest first.
     *
     * @return array[]
     */
    public function since(int $from): array
    {
        $out = [];
        foreach ([$this->file . '.1', $this->file] as $f) {
            if (!is_file($f)) continue;
            $fh = @fopen($f, 'r');
            if ($fh === false) continue;
            while (($line = fgets($fh)) !== false) {
                $rec = json_decode($line, true);
                if (is_array($rec) && (int)($rec['time'] ?? 0) >= $from) $out[] = $rec;
            }
            fclose($fh);
        }
        return array_reverse($out);
    }

    /**
     * The most recent events, newest first.
     *
     * @return array[]
     */
    public function recent(int $limit = 50): array
    {
        if (!is_file($this->file)) return [];
        $fh = @fopen($this->file, 'r');
        if ($fh === false) return [];
        // read the tail only — enough for $limit lines of typical length
        $size = filesize($this->file);
        $chunk = min($size, $limit * 600);
        fseek($fh, $size - $chunk);
        $data = (string)fread($fh, $chunk);
        fclose($fh);

        $lines = array_reverse(array_filter(explode("\n", $data), 'strlen'));
        $out = [];
        foreach ($lines as $line) {
            $rec = json_decode($line, true);
            if (is_array($rec)) $out[] = $rec;   // a line cut off by the chunk boundary just fails to parse
            if (count($out) >= $limit) break;
        }
        return $out;
    }
}
