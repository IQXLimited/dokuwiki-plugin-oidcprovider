<?php
/**
 * Options for the oidcprovider plugin (Admin → Configuration Settings)
 */

$meta['issuer_path']    = ['string', '_pattern' => '/^[a-z0-9_-]+(\/[a-z0-9_-]+)*$/', '_caution' => 'danger'];
$meta['data_dir']       = ['string', '_caution' => 'warning'];
$meta['redis_host']     = ['string'];
$meta['redis_port']     = ['numeric', '_min' => 1, '_max' => 65535];
$meta['redis_password'] = ['password', '_code' => 'base64'];
$meta['redis_db']       = ['numeric', '_min' => 0];
$meta['redis_prefix']   = ['string', '_pattern' => '/^[A-Za-z0-9:_-]{1,40}$/'];
$meta['groups_claim_prefix'] = ['string', '_pattern' => '/^[A-Za-z0-9_.-]*$/'];
$meta['rate_limit'] = ['numeric', '_min' => 0];
$meta['picture_url'] = ['string'];
$meta['signin_delay'] = ['numeric', '_min' => 0, '_max' => 10];
$meta['consent_remember_default'] = ['onoff'];
$meta['email_verified'] = ['onoff'];
