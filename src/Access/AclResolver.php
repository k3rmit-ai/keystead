<?php

declare(strict_types=1);

namespace Keystead\Access;

use Keystead\Identity\Principal\PrincipalType;

/**
 * The decision rules of ADR 0019, without any I/O. AccessControlService
 * builds the subject and path and is the only caller.
 */
final class AclResolver
{
    public static function resolve(Subject $subject, AclPath $path): Permission
    {
        if (!$subject->active || !$subject->tenantId->equals($path->tenantId)) {
            return Permission::None;
        }

        if (null !== $path->personalOwnerId) {
            $permission = $path->personalOwnerId === $subject->userId ? Permission::Manage : Permission::None;
        } else {
            $permission = self::fromAcl($subject, $path->levels);
        }

        if ($subject->administratorWithVisibility) {
            $permission = $permission->max(Permission::Read);
        }

        return $subject->readOnly ? $permission->capAt(Permission::Read) : $permission;
    }

    /**
     * @param list<list<AclEntry>> $levels
     */
    private static function fromAcl(Subject $subject, array $levels): Permission
    {
        $groups = array_flip($subject->groupIds);
        foreach ($levels as $entries) {
            $own = null;
            $groupLevels = [];
            foreach ($entries as $entry) {
                if (PrincipalType::User === $entry->principalType && $entry->principalId === $subject->userId) {
                    $own = $entry->level;
                } elseif (PrincipalType::Group === $entry->principalType && isset($groups[$entry->principalId])) {
                    $groupLevels[] = $entry->level;
                }
            }
            if (null !== $own) {
                return $own;
            }
            if ([] !== $groupLevels) {
                $best = Permission::None;
                foreach ($groupLevels as $level) {
                    if (Permission::None === $level) {
                        return Permission::None;
                    }
                    $best = $best->max($level);
                }

                return $best;
            }
        }

        return Permission::None;
    }
}
