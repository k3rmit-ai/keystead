<?php

declare(strict_types=1);

namespace Keystead\Shared\Database;

enum DatabaseFamily: string
{
    /** MySQL and MariaDB. */
    case MySql = 'mysql';
    case PostgreSql = 'postgresql';
}
