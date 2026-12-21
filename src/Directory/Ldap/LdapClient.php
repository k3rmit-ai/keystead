<?php

declare(strict_types=1);

namespace Keystead\Directory\Ldap;

use Keystead\Directory\Domain\DirectoryConnection;
use Keystead\Directory\Domain\TransportSecurity;
use Keystead\Identity\Directory\DirectoryUnavailable;

/**
 * A connection to a tenant's directory on top of ext-ldap.
 *
 * - Always encrypted: LDAPS or StartTLS before anything else, with the
 *   certificate verified against the tenant's CAs (or the system's).
 * - The servers are tried in order until one accepts the service account.
 * - Searches use paged results.
 *
 * libldap applies a CA file set on a connection only to StartTLS; for LDAPS
 * it uses the library-wide setting. Both are therefore set right before
 * every connection, so one tenant's CA never verifies another tenant's
 * server (PHP runs one request or message at a time per process).
 */
final class LdapClient
{
    private const int LDAP_INVALID_CREDENTIALS = 49;

    private ?string $caFile = null;

    private function __construct(
        private ?\LDAP\Connection $link,
        public readonly string $server,
        ?string $caFile,
        private readonly string $serviceDn,
        #[\SensitiveParameter]
        private ?string $servicePassword,
    ) {
        $this->caFile = $caFile;
    }

    public function __destruct()
    {
        $this->close();
    }

    /**
     * Connects to the first server that accepts the service account.
     *
     * @throws DirectoryUnavailable when no server can be used, or the service account is refused
     */
    public static function open(DirectoryConnection $connection, #[\SensitiveParameter] string $bindPassword): self
    {
        if ('' === $bindPassword) {
            throw new DirectoryUnavailable('The service account has no password.');
        }
        $errors = [];
        // All servers together get at most twice the timeout of one.
        $deadline = microtime(true) + 2 * $connection->timeoutSeconds();
        foreach ($connection->servers() as [$host, $port]) {
            if (microtime(true) > $deadline) {
                $errors[] = 'time is up before '.$host.':'.$port;
                break;
            }
            $caFile = self::caFile($connection->caCertificates());
            $link = null;
            try {
                $link = self::connect($connection, $host, $port, $caFile);
                if (@ldap_bind($link, $connection->bindDn(), $bindPassword)) {
                    return new self($link, $host.':'.$port, $caFile, $connection->bindDn(), $bindPassword);
                }
                $errno = ldap_errno($link);
                $error = self::describe($link);
                if (self::LDAP_INVALID_CREDENTIALS === $errno) {
                    // The same account on every server: no point in trying the others.
                    throw new DirectoryUnavailable('The directory refused the service account.');
                }
                $errors[] = $host.':'.$port.': '.$error;
            } catch (DirectoryUnavailable $e) {
                self::discard($link, $caFile);
                throw $e;
            } catch (\RuntimeException $e) {
                $errors[] = $host.':'.$port.': '.$e->getMessage();
            }
            self::discard($link, $caFile);
        }

        throw new DirectoryUnavailable('No directory server could be used ('.implode('; ', $errors).').');
    }

    /**
     * Checks an account's password with a bind as that account, then binds
     * as the service account again so the connection stays usable. Empty
     * passwords are refused here: LDAP treats them as an anonymous bind
     * that "succeeds".
     *
     * @return bool false for wrong credentials or an account the directory refuses
     *
     * @throws DirectoryUnavailable when the server cannot be asked
     */
    public function checkPassword(string $dn, #[\SensitiveParameter] string $password): bool
    {
        if ('' === $password || '' === $dn || str_contains($password, "\0")) {
            return false;
        }
        $link = $this->link();
        $accepted = @ldap_bind($link, $dn, $password);
        $unreachable = !$accepted && \in_array(ldap_errno($link), [-1, 51, 52, 81, 91], true);
        if ($unreachable || !@ldap_bind($link, $this->serviceDn, $this->servicePassword ?? '')) {
            $message = self::describe($link);
            $this->close();

            throw new DirectoryUnavailable('The directory server stopped answering: '.$message);
        }

        return $accepted;
    }

    /**
     * Searches below $base; yields entries with lower-case attribute names.
     * With $complete, a result the server cut short (size limit) is an
     * error instead of a partial result.
     *
     * @param list<string> $attributes
     *
     * @return \Generator<int, LdapEntry>
     *
     * @throws DirectoryUnavailable
     */
    public function search(string $base, string $filter, array $attributes, int $pageSize = 500, int $limit = 0, bool $complete = false): \Generator
    {
        $link = $this->link();
        $cookie = '';
        $count = 0;
        while (true) {
            $controls = [['oid' => \LDAP_CONTROL_PAGEDRESULTS, 'value' => ['size' => $pageSize, 'cookie' => $cookie]]];
            $result = @ldap_search($link, $base, $filter, $attributes, 0, 0, 0, \LDAP_DEREF_NEVER, $controls);
            if (!$result instanceof \LDAP\Result) {
                throw new DirectoryUnavailable('The directory search failed: '.self::describe($link));
            }
            $errcode = 0;
            $responseControls = [];
            $matched = $message = null;
            $referrals = [];
            $parsed = ldap_parse_result($link, $result, $errcode, $matched, $message, $referrals, $responseControls);
            $errcode = \is_int($errcode) ? $errcode : -1;
            // 11: administrative limit exceeded. OpenLDAP refuses pages larger
            // than its limit (Active Directory shortens them): start again
            // with smaller pages, before anything was returned.
            if (11 === $errcode && '' === $cookie && $pageSize > 1) {
                $pageSize = max(1, intdiv($pageSize, 10));
                continue;
            }
            // 4: size limit exceeded, with the entries up to the limit; an
            // error when the caller needs every entry (synchronisation).
            if (!$parsed || (0 !== $errcode && (4 !== $errcode || $complete))) {
                throw new DirectoryUnavailable('The directory search failed: '.ldap_err2str($errcode));
            }
            $entries = ldap_get_entries($link, $result);
            if (false === $entries) {
                throw new DirectoryUnavailable('The directory search failed: '.self::describe($link));
            }
            foreach ($entries as $key => $entry) {
                if (!\is_int($key) || !\is_array($entry)) {
                    continue;
                }
                yield LdapEntry::fromExtLdap($entry);
                if (0 !== $limit && ++$count >= $limit) {
                    return;
                }
            }
            $cookie = self::pagingCookie($responseControls);
            if ('' === $cookie) {
                return;
            }
        }
    }

    public function close(): void
    {
        if (null !== $this->link) {
            @ldap_unbind($this->link);
            $this->link = null;
        }
        self::removeCaFile($this->caFile);
        $this->caFile = null;
        if (null !== $this->servicePassword) {
            sodium_memzero($this->servicePassword);
            $this->servicePassword = null;
        }
    }

    private static function pagingCookie(mixed $controls): string
    {
        $control = \is_array($controls) ? ($controls[\LDAP_CONTROL_PAGEDRESULTS] ?? null) : null;
        $value = \is_array($control) ? ($control['value'] ?? null) : null;
        $cookie = \is_array($value) ? ($value['cookie'] ?? '') : '';

        return \is_string($cookie) ? $cookie : '';
    }

    private function link(): \LDAP\Connection
    {
        return $this->link ?? throw new DirectoryUnavailable('The directory connection is closed.');
    }

    /**
     * @throws \RuntimeException when the connection cannot be set up
     */
    private static function connect(DirectoryConnection $connection, string $host, int $port, ?string $caFile): \LDAP\Connection
    {
        $tls = TransportSecurity::Ldaps === $connection->transport();
        $caOption = null === $caFile ? self::systemCa() : [\LDAP_OPT_X_TLS_CACERTFILE, $caFile];
        // Library-wide for LDAPS (per connection below for StartTLS); see the class comment.
        ldap_set_option(null, \LDAP_OPT_X_TLS_REQUIRE_CERT, \LDAP_OPT_X_TLS_HARD);
        if (null !== $caOption) {
            ldap_set_option(null, $caOption[0], $caOption[1]);
        }
        $link = @ldap_connect(($tls ? 'ldaps://' : 'ldap://').$host.':'.$port);
        if (!$link instanceof \LDAP\Connection) {
            throw new \RuntimeException('invalid server address');
        }
        $seconds = $connection->timeoutSeconds();
        ldap_set_option($link, \LDAP_OPT_PROTOCOL_VERSION, 3);
        ldap_set_option($link, \LDAP_OPT_REFERRALS, 0);
        // Connecting, waiting for any answer (binds included), and searching on the server.
        ldap_set_option($link, \LDAP_OPT_NETWORK_TIMEOUT, $seconds);
        ldap_set_option($link, \LDAP_OPT_TIMEOUT, $seconds);
        ldap_set_option($link, \LDAP_OPT_TIMELIMIT, $seconds);
        ldap_set_option($link, \LDAP_OPT_X_TLS_REQUIRE_CERT, \LDAP_OPT_X_TLS_HARD);
        if (null !== $caOption) {
            ldap_set_option($link, $caOption[0], $caOption[1]);
        }
        if (!$tls && !@ldap_start_tls($link)) {
            $error = self::describe($link);
            @ldap_unbind($link);
            throw new \RuntimeException('StartTLS failed: '.$error);
        }

        return $link;
    }

    /**
     * @return array{int, string}|null the option that points libldap at the system's CAs
     */
    private static function systemCa(): ?array
    {
        $locations = openssl_get_cert_locations();
        $file = $locations['default_cert_file'] ?? '';
        if ('' !== $file && is_readable($file)) {
            return [\LDAP_OPT_X_TLS_CACERTFILE, $file];
        }
        $dir = $locations['default_cert_dir'] ?? '';

        return '' !== $dir && is_dir($dir) ? [\LDAP_OPT_X_TLS_CACERTDIR, $dir] : null;
    }

    /**
     * The tenant's CA certificates in a private temporary file (libldap
     * reads CAs from files only), removed when the connection closes.
     */
    private static function caFile(?string $pem): ?string
    {
        if (null === $pem) {
            return null;
        }
        $file = tempnam(sys_get_temp_dir(), 'keystead-ca-');
        if (false === $file || !chmod($file, 0o600) || false === file_put_contents($file, $pem)) {
            throw new DirectoryUnavailable('The CA certificates could not be prepared.');
        }

        return $file;
    }

    private static function removeCaFile(?string $file): void
    {
        if (null !== $file && is_file($file)) {
            @unlink($file);
            // Point the library-wide setting back at the system's CAs.
            $system = self::systemCa();
            if (null !== $system) {
                @ldap_set_option(null, $system[0], $system[1]);
            }
        }
    }

    private static function discard(?\LDAP\Connection $link, ?string $caFile): void
    {
        if (null !== $link) {
            @ldap_unbind($link);
        }
        self::removeCaFile($caFile);
    }

    private static function describe(\LDAP\Connection $link): string
    {
        $diagnostic = null;
        @ldap_get_option($link, \LDAP_OPT_DIAGNOSTIC_MESSAGE, $diagnostic);
        $text = ldap_error($link);

        return \is_string($diagnostic) && '' !== $diagnostic ? $text.' ('.mb_substr($diagnostic, 0, 200).')' : $text;
    }
}
