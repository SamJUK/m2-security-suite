<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Console\Command;

use Magento\Framework\App\Area;
use Magento\Framework\App\State;
use SamJUK\SecurityCsp\Model\ResourceModel\PageBaseline;
use SamJUK\SecurityCsp\Model\ResourceModel\Script;
use SamJUK\SecurityCsp\Service\Inventory;
use SamJUK\SecurityCsp\Service\PageScanner;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class InventoryCommand extends Command
{
    public function __construct(
        private readonly Inventory $inventory,
        private readonly PageScanner $scanner,
        private readonly PageBaseline $baseline,
        private readonly Script $scripts,
        private readonly State $state
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('security:csp:inventory')
            ->setDescription('Payment page script inventory: list, scan, approve, or export the PCI DSS 6.4.3 evidence')
            ->addOption('scan', null, InputOption::VALUE_NONE, 'Run the payment page scan now')
            ->addOption('export', null, InputOption::VALUE_REQUIRED, 'Export format: csv')
            ->addOption('output', null, InputOption::VALUE_REQUIRED, 'Write the export to this file instead of stdout')
            ->addOption('approve', null, InputOption::VALUE_REQUIRED, 'Approve an inventory script by script_id')
            ->addOption('approve-baseline', null, InputOption::VALUE_REQUIRED, 'Approve a header or handler by baseline_id')
            ->addOption('justification', null, InputOption::VALUE_REQUIRED, 'Why the item is on the payment page')
            ->addOption('user', null, InputOption::VALUE_REQUIRED, 'Who is approving', get_current_user() . ' (cli)')
            ->addOption('headers', null, InputOption::VALUE_NONE, 'List headers and handlers instead of scripts');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        try {
            $this->state->setAreaCode(Area::AREA_CRONTAB);
        } catch (\Throwable) {
        }

        if ($input->getOption('scan')) {
            return $this->scan($output);
        }
        if ($input->getOption('export') !== null) {
            return $this->export($input, $output);
        }
        if ($input->getOption('approve') !== null || $input->getOption('approve-baseline') !== null) {
            return $this->approve($input, $output);
        }
        return $input->getOption('headers') ? $this->listBaseline($output) : $this->listScripts($output);
    }

    private function scan(OutputInterface $output): int
    {
        $table = new Table($output);
        $table->setHeaders(['Route', 'Result', 'Items', 'New', 'Changed', 'Removed', 'Note']);
        $results = $this->scanner->scan();
        foreach ($results as $route => $result) {
            $table->addRow([$route, $result['status'], $result['items'], $result['new'], $result['changed'], $result['removed'], (string) $result['note']]);
        }
        $table->render();
        return !$results || in_array('failed', array_column($results, 'status'), true)
            ? Command::FAILURE
            : Command::SUCCESS;
    }

    private function export(InputInterface $input, OutputInterface $output): int
    {
        if (strtolower((string) $input->getOption('export')) !== 'csv') {
            $output->writeln('<error>Only --export=csv is supported.</error>');
            return Command::INVALID;
        }
        $file = $input->getOption('output');
        $handle = fopen($file ?: 'php://output', 'w');
        if ($handle === false) {
            $output->writeln(sprintf('<error>Cannot write %s</error>', $file));
            return Command::FAILURE;
        }
        $count = $this->inventory->writeCsv($handle);
        fclose($handle);
        if ($file) {
            $output->writeln(sprintf('Wrote %d rows to %s', $count, $file));
        }
        return Command::SUCCESS;
    }

    private function approve(InputInterface $input, OutputInterface $output): int
    {
        $user = (string) $input->getOption('user');
        $justification = (string) $input->getOption('justification');
        try {
            $approved = $input->getOption('approve') !== null
                ? $this->inventory->approveScript((int) $input->getOption('approve'), $justification, $user)
                : $this->inventory->approveBaseline((int) $input->getOption('approve-baseline'), $justification, $user);
        } catch (\InvalidArgumentException $e) {
            $output->writeln('<error>' . $e->getMessage() . '</error>');
            return Command::INVALID;
        }
        $output->writeln($approved ? 'Approved.' : '<error>No such item, or it has been removed from the page.</error>');
        return $approved ? Command::SUCCESS : Command::FAILURE;
    }

    private function listScripts(OutputInterface $output): int
    {
        $table = new Table($output);
        $table->setHeaders(['ID', 'Route', 'Type', 'Host', 'Path / hash', 'Source', 'Status', 'Approved by', 'Last seen']);
        foreach ($this->scripts->getList() as $row) {
            $table->addRow([
                $row['script_id'],
                $row['route'],
                $row['kind'],
                (string) $row['src_host'],
                mb_strimwidth((string) ($row['kind'] === 'inline' ? $row['inline_hash'] : $row['src_path']), 0, 60, '…'),
                $row['source'],
                $row['status'],
                (string) $row['approved_by'],
                $row['last_seen'],
            ]);
        }
        $table->render();
        return Command::SUCCESS;
    }

    private function listBaseline(OutputInterface $output): int
    {
        $table = new Table($output);
        $table->setHeaders(['ID', 'Route', 'Kind', 'Item', 'Status', 'Approved by', 'Last seen']);
        foreach ($this->baseline->getList(PageBaseline::DIRECT_APPROVAL_KINDS, 1000) as $row) {
            $table->addRow([$row['baseline_id'], $row['route'], $row['kind'], mb_strimwidth($row['item'], 0, 70, '…'), $row['status'], (string) $row['approved_by'], $row['last_seen']]);
        }
        $table->render();
        return Command::SUCCESS;
    }
}
