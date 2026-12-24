<?php

declare(strict_types=1);

namespace Keystead\Import\Source;

/**
 * The uploaded file cannot be imported as a whole. The reason is a
 * translation key suffix (import.unreadable.<reason>); the message never
 * quotes file contents.
 */
final class UnreadableFile extends \RuntimeException
{
    public const string NOT_UTF8 = 'not_utf8';
    public const string TOO_LARGE = 'too_large';
    public const string EMPTY = 'empty';
    public const string TOO_MANY = 'too_many';
    public const string MALFORMED = 'malformed';
    public const string DOCTYPE = 'doctype';
    public const string WRONG_FORMAT = 'wrong_format';
    public const string ENCRYPTED = 'encrypted';
    /** A password-protected Bitwarden export without its password (ADR 0044). */
    public const string PASSWORD_NEEDED = 'file_password';
    public const string PASSWORD_WRONG = 'file_password_wrong';
    public const string ARGON2 = 'argon2';
    public const string COLUMNS = 'columns';

    public function __construct(public readonly string $reason, ?int $line = null)
    {
        parent::__construct(null === $line ? \sprintf('The file cannot be imported (%s).', $reason) : \sprintf('The file cannot be imported (%s, line %d).', $reason, $line));
    }
}
