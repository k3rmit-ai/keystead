<?php

declare(strict_types=1);

namespace Keystead\Audit;

/**
 * Details of an audit event: a flat map of names to scalar values.
 *
 * Audit events must never contain secrets. Names that suggest secret
 * values are refused outright; values are limited in size. Encoded
 * canonically (sorted, fixed JSON flags), so the hash is reproducible.
 */
final class AuditContext
{
    public const int MAX_ENTRIES = 32;
    public const int MAX_VALUE_LENGTH = 500;
    /** Bytes; well below the smallest TEXT column (MySQL: 65,535). */
    public const int MAX_ENCODED_BYTES = 8192;

    /** Name parts that never belong into an audit log. */
    private const array FORBIDDEN = ['password', 'passwd', 'passphrase', 'secret', 'token', 'privatekey', 'private_key', 'seed', 'otp', 'totp', 'plaintext', 'cookie', 'session', 'authorization', 'credential'];

    /**
     * @param array<array-key, mixed> $context names must be strings, values scalar or null
     *
     * @throws InvalidAuditEvent
     */
    public static function encode(array $context): string
    {
        if (\count($context) > self::MAX_ENTRIES) {
            throw new InvalidAuditEvent('Too many audit context entries.');
        }
        $clean = [];
        foreach ($context as $name => $value) {
            $name = (string) $name;
            if (1 !== preg_match('/^[a-z][a-z0-9_]{0,63}$/D', $name)) {
                throw new InvalidAuditEvent(\sprintf('Invalid audit context name "%s".', AuditText::limit($name, 64)));
            }
            $compact = str_replace('_', '', $name);
            foreach (self::FORBIDDEN as $forbidden) {
                if (str_contains($compact, str_replace('_', '', $forbidden))) {
                    throw new InvalidAuditEvent(\sprintf('Audit context name "%s" suggests a secret; secrets never go into the audit log.', $name));
                }
            }
            if (null !== $value && !\is_scalar($value)) {
                throw new InvalidAuditEvent('Audit context values must be scalar or null.');
            }
            if (\is_string($value)) {
                $value = AuditText::limit($value, self::MAX_VALUE_LENGTH);
            } elseif (\is_float($value) && !is_finite($value)) {
                throw new InvalidAuditEvent('Audit context values must be finite.');
            }
            $clean[$name] = $value;
        }
        ksort($clean, \SORT_STRING);

        $encoded = json_encode((object) $clean, \JSON_UNESCAPED_SLASHES | \JSON_UNESCAPED_UNICODE | \JSON_PRESERVE_ZERO_FRACTION | \JSON_THROW_ON_ERROR);
        if (\strlen($encoded) > self::MAX_ENCODED_BYTES) {
            throw new InvalidAuditEvent('Audit context is too large.');
        }

        return $encoded;
    }
}
