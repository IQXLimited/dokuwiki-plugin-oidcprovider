<?php

namespace dokuwiki\plugin\oidcprovider\src;

/**
 * Remembered approvals ("Allow ClipSync to see your name and email"), in consents.json.
 *
 * Keyed by the person's subject ID (not username), per app, with the scopes they approved.
 * A later request for more scopes asks again.
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class ConsentStore
{
    /** @var JsonFile */
    protected $json;

    public function __construct(string $dataDir, callable $writer)
    {
        $this->json = new JsonFile(rtrim($dataDir, '/') . '/consents.json', $writer);
    }

    /**
     * Has this person already approved all of these scopes for this app?
     *
     * @param string[] $scopes
     */
    public function covers(string $sub, string $clientId, array $scopes): bool
    {
        $saved = $this->json->read()['consents'][$sub][$clientId]['scope'] ?? null;
        return is_array($saved) && !array_diff($scopes, $saved);
    }

    /**
     * Remember an approval (adding to anything approved before).
     *
     * @param string[] $scopes
     */
    public function grant(string $sub, string $clientId, array $scopes): void
    {
        $this->json->modify(static function (array $data) use ($sub, $clientId, $scopes) {
            $all = $data['consents'] ?? [];
            $old = $all[$sub][$clientId]['scope'] ?? [];
            $all[$sub][$clientId] = ['scope' => array_values(array_unique(array_merge($old, $scopes))), 'time' => time()];
            return ['version' => 1, 'consents' => $all];
        });
    }

    /**
     * How many people have a saved approval for this app.
     */
    public function countForApp(string $clientId): int
    {
        $n = 0;
        foreach ($this->json->read()['consents'] ?? [] as $apps) {
            if (isset($apps[$clientId])) $n++;
        }
        return $n;
    }

    /**
     * Forget every saved approval for an app (everyone is asked again).
     */
    public function forgetApp(string $clientId): void
    {
        $this->json->modify(static function (array $data) use ($clientId) {
            $all = $data['consents'] ?? [];
            foreach ($all as $sub => $apps) {
                unset($all[$sub][$clientId]);
                if (!$all[$sub]) unset($all[$sub]);
            }
            return ['version' => 1, 'consents' => $all];
        });
    }
}
