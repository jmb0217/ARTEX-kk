"use client";

import * as React from "react";

import { BugIcon } from "lucide-react";

import {
  Combobox,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxInput,
  ComboboxItem,
  ComboboxList,
} from "@/components/ui/combobox";
import { useUITranslation } from "@/i18n/use-ui-translation";
import type { FindingTaskOption } from "@/lib/types";

import { UNASSIGNED_TASK } from "./findings-table";

// One entry of the searchable task dropdown: the two pinned scopes plus one row
// per task that currently owns findings.
interface TaskFilterOption {
  value: string; // "all" | UNASSIGNED_TASK | String(task.id)
  label: string;
  search: string;
  count?: number;
}

// Case-insensitive substring, falling back to in-order subsequence so "web扫"
// still matches "Web 登录扫描". Empty query keeps every option.
function fuzzyMatch(needle: string, haystack: string): boolean {
  const query = needle.trim().toLowerCase();
  if (!query) return true;
  const text = haystack.toLowerCase();
  if (text.includes(query)) return true;
  let cursor = 0;
  for (const ch of text) {
    if (ch === query[cursor]) cursor += 1;
    if (cursor >= query.length) return true;
  }
  return false;
}

export function FindingTaskFilter({
  tasks,
  value,
  onValueChange,
}: {
  tasks: FindingTaskOption[];
  value: string;
  onValueChange: (next: string) => void;
}) {
  const { ui } = useUITranslation();
  const allLabel = ui("screen.6ff947356394e3");
  const unassignedLabel = ui("screen.dde6973aeb2ebd");

  const options = React.useMemo<TaskFilterOption[]>(() => {
    const list: TaskFilterOption[] = [
      { value: "all", label: allLabel, search: allLabel },
      { value: UNASSIGNED_TASK, label: unassignedLabel, search: unassignedLabel },
    ];
    for (const task of tasks) {
      const id = String(task.id);
      const label = task.name?.length ? task.name : task.description || ui("screen.7745921f06386f", { v0: id });
      list.push({
        value: id,
        label,
        search: `${label} ${task.description} ${id}`,
        count: task.count,
      });
    }
    return list;
  }, [tasks, allLabel, unassignedLabel, ui]);

  // The input mirrors the current selection whenever the user is not typing, so
  // external resets (e.g. a task disappearing from stats) stay visible.
  const selectedLabel = options.find((option) => option.value === value)?.label ?? "";
  const [inputValue, setInputValue] = React.useState(selectedLabel);
  const pickedRef = React.useRef(false);

  React.useEffect(() => {
    setInputValue(selectedLabel);
  }, [selectedLabel]);

  return (
    <Combobox
      items={options}
      itemToStringLabel={(option) => option.label}
      itemToStringValue={(option) => option.value}
      filter={(option, query) => fuzzyMatch(query, option.search)}
      inputValue={inputValue}
      onInputValueChange={setInputValue}
      value={options.find((option) => option.value === value) ?? null}
      onValueChange={(option) => {
        if (!option) return;
        pickedRef.current = true;
        setInputValue(option.label);
        onValueChange(option.value);
      }}
      onOpenChange={(open) => {
        // Revert free-typed text that was never committed to a selection.
        if (!open && !pickedRef.current) setInputValue(selectedLabel);
        pickedRef.current = false;
      }}
    >
      <ComboboxInput
        className="h-7 w-48 shrink-0"
        placeholder={ui("screen.5253040db8643c")}
        aria-label={ui("screen.5253040db8643c")}
      />
      <ComboboxContent align="start" sideOffset={4}>
        <ComboboxEmpty>{ui("findingTaskFilter.noMatches")}</ComboboxEmpty>
        <ComboboxList>
          {(option) => (
            <ComboboxItem key={option.value} value={option}>
              <span className="flex min-w-0 flex-1 items-center gap-2">
                <span className="min-w-0 flex-1 truncate" title={option.label}>
                  {option.label}
                </span>
                {option.count != null ? (
                  <span className="inline-flex shrink-0 items-center gap-1 text-muted-foreground tabular-nums">
                    <BugIcon className="size-3.5" aria-hidden="true" />
                    {option.count}
                  </span>
                ) : null}
              </span>
            </ComboboxItem>
          )}
        </ComboboxList>
      </ComboboxContent>
    </Combobox>
  );
}
