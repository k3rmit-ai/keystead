<?php

declare(strict_types=1);

namespace Keystead\Crypto\Command;

use Keystead\Crypto\RootKey\RootKey;
use Keystead\Crypto\RootKey\RootKeyFile;
use Keystead\Crypto\SymmetricKey;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:key:generate-root', description: 'Write a new root key to a new file')]
final class GenerateRootKeyCommand extends Command
{
    protected function configure(): void
    {
        $this
            ->addOption('output', null, InputOption::VALUE_REQUIRED, 'File to create (mode 0600; must not exist)')
            ->setHelp(<<<'HELP'
                Creates a file with one new root key. The key is never printed.

                For a new installation, move the file to the configured location
                (default <info>/etc/keystead/root.key</info>, mode 0640, owner root, group of the
                application users). To rotate the root key, put the new line in front of the
                existing one and run <info>keystead:key:rewrap</info>. See docs/ops/keys.md.

                Keep an offline copy: without the root key all data is lost.
                HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $path = $input->getOption('output');
        if (!\is_string($path) || '' === $path) {
            $output->writeln('<error>Give the file to create with --output=FILE.</error>');

            return Command::INVALID;
        }

        $previous = umask(0o077);
        try {
            $handle = @fopen($path, 'x');
        } finally {
            umask($previous);
        }
        if (false === $handle) {
            $output->writeln(\sprintf('<error>Cannot create %s (it must not exist yet).</error>', $path));

            return Command::FAILURE;
        }
        chmod($path, 0o600);

        $key = new RootKey(SymmetricKey::generate());
        $line = RootKeyFile::line($key->key);
        $contents = "# Keystead root key. Keep an offline copy; without it all data is lost.\n".$line."\n";
        sodium_memzero($line);
        $written = fwrite($handle, $contents);
        $complete = \strlen($contents) === $written && fflush($handle);
        sodium_memzero($contents);
        fclose($handle);
        if (!$complete) {
            @unlink($path);
            $output->writeln(\sprintf('<error>Writing %s failed.</error>', $path));

            return Command::FAILURE;
        }

        $output->writeln(\sprintf('Wrote a new root key (id %s) to %s.', $key->id, $path));

        return Command::SUCCESS;
    }
}
