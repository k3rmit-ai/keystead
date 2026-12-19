<?php

declare(strict_types=1);

namespace Keystead\Identity\Command;

use Symfony\Component\Console\Helper\QuestionHelper;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\StreamableInputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Question\Question;

/**
 * Reads passwords on the command line: asked twice without echo, or one
 * line per password from standard input. Never from arguments, where other
 * users of the server could see them.
 */
final class PasswordPrompt
{
    /**
     * @return ?string null when the two entries differ
     */
    public static function ask(QuestionHelper $helper, InputInterface $input, OutputInterface $output, string $label, bool $fromStdin): ?string
    {
        if ($fromStdin) {
            $stream = $input instanceof StreamableInputInterface ? $input->getStream() : null;
            $line = fgets($stream ?? \STDIN);

            return false === $line ? '' : rtrim($line, "\r\n");
        }

        $question = new Question($label.': ');
        $question->setHidden(true)->setHiddenFallback(false);
        $password = $helper->ask($input, $output, $question);
        $repeat = new Question('Repeat the password: ');
        $repeat->setHidden(true)->setHiddenFallback(false);
        $again = $helper->ask($input, $output, $repeat);
        if (!\is_string($password) || !\is_string($again) || !hash_equals($password, $again)) {
            $output->writeln('<error>The passwords do not match.</error>');

            return null;
        }

        return $password;
    }
}
