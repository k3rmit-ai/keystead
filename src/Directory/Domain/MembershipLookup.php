<?php

declare(strict_types=1);

namespace Keystead\Directory\Domain;

/**
 * How Keystead finds out which groups a directory user belongs to.
 */
enum MembershipLookup: string
{
    /**
     * Active Directory: nested groups through LDAP_MATCHING_RULE_IN_CHAIN
     * (1.2.840.113556.1.4.1941), plus the user's primary group.
     */
    case ActiveDirectory = 'ad_nested';

    /**
     * Groups list their members by DN (groupOfNames "member",
     * groupOfUniqueNames "uniqueMember"); groups inside groups count.
     */
    case MemberDn = 'member';

    /** posixGroup: groups list their members by login name ("memberUid"); not nested. */
    case MemberUid = 'member_uid';
}
