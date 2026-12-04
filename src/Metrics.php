<?php

namespace dokuwiki\plugin\oidcprovider\src;

/**
 * Sign-in statistics for the admin overview, worked out from the audit log.
 *
 * "Sign-ins" are completed authorizations (someone arriving at an app signed in); token refreshes
 * are not counted, so the numbers reflect people actually signing in.
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class Metrics
{
    public const DAYS = 30;

    /**
     * @param array[] $events audit events (any order)
     * @param array<string,array> $apps registered apps by client ID
     */
    public static function compute(array $events, array $apps, ?int $now = null): array
    {
        $now = $now ?? time();
        $today = strtotime('today', $now);
        $from = $today - (self::DAYS - 1) * 86400;

        $days = [];
        for ($i = 0; $i < self::DAYS; $i++) {
            $days[date('Y-m-d', $from + $i * 86400)] = ['signin' => 0, 'denied' => 0];
        }

        $out = [
            'signins_today' => 0, 'signins_7d' => 0, 'signins_30d' => 0,
            'people_30d'    => 0, 'denied_30d' => 0, 'errors_30d' => 0,
            'days'          => [], 'apps' => [], 'top_people' => [],
        ];
        $people = [];
        $perApp = [];
        foreach ($apps as $id => $app) {
            $perApp[$id] = ['name' => $app['name'], 'signins' => 0, 'people' => [], 'denied' => 0, 'last' => null];
        }

        foreach ($events as $e) {
            $t = (int)($e['time'] ?? 0);
            $ev = (string)($e['event'] ?? '');
            $client = (string)($e['client'] ?? '');
            $user = (string)($e['user'] ?? '');

            // last sign-in per app counts regardless of the window
            if ($ev === 'signin' && isset($perApp[$client]) && $t > (int)$perApp[$client]['last']) {
                $perApp[$client]['last'] = $t;
            }
            if ($t < $from) continue;
            $day = date('Y-m-d', $t);

            if ($ev === 'signin') {
                $out['signins_30d']++;
                if ($t >= $today) $out['signins_today']++;
                if ($t >= $today - 6 * 86400) $out['signins_7d']++;
                if (isset($days[$day])) $days[$day]['signin']++;
                if ($user !== '') $people[$user] = ($people[$user] ?? 0) + 1;
                if (isset($perApp[$client])) {
                    $perApp[$client]['signins']++;
                    $perApp[$client]['people'][$user] = true;
                }
            } elseif ($ev === 'denied') {
                $out['denied_30d']++;
                if (isset($days[$day])) $days[$day]['denied']++;
                if (isset($perApp[$client])) $perApp[$client]['denied']++;
            } elseif ($ev === 'error') {
                $out['errors_30d']++;
            }
        }

        $out['people_30d'] = count($people);
        arsort($people);
        $out['top_people'] = array_slice($people, 0, 5, true);
        foreach ($perApp as $id => $a) {
            $a['people'] = count($a['people']);
            $out['apps'][$id] = $a;
        }
        uasort($out['apps'], static fn($a, $b) => $b['signins'] <=> $a['signins'] ?: strcasecmp($a['name'], $b['name']));
        $out['days'] = $days;
        return $out;
    }
}
