"use client";

import { useId, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { generatePassword } from "@/lib/password-generator";

interface PasswordGeneratorProps {
  onSelect: (password: string) => void;
}

export function PasswordGenerator({ onSelect }: PasswordGeneratorProps) {
  const [length, setLength] = useState(16);
  const [uppercase, setUppercase] = useState(true);
  const [lowercase, setLowercase] = useState(true);
  const [numbers, setNumbers] = useState(true);
  const [symbols, setSymbols] = useState(true);
  const [generated, setGenerated] = useState("");
  const [copied, setCopied] = useState(false);
  // Unique per instance: the add dialog and the edit form can both
  // render a generator at the same time.
  const lengthId = useId();

  function handleGenerate() {
    if (!uppercase && !lowercase && !numbers && !symbols) return;

    const password = generatePassword({
      length,
      uppercase,
      lowercase,
      numbers,
      symbols,
    });
    setGenerated(password);
    setCopied(false);
  }

  function handleCopy() {
    if (!generated) return;
    navigator.clipboard.writeText(generated);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  function handleUse() {
    if (!generated) return;
    onSelect(generated);
  }

  const noTypeSelected = !uppercase && !lowercase && !numbers && !symbols;

  return (
    <div className="space-y-4 rounded-md border p-4">
      <h3 className="font-medium">Password Generator</h3>

      <div className="space-y-2">
        <Label htmlFor={lengthId}>Length: {length}</Label>
        <input
          id={lengthId}
          type="range"
          min={8}
          max={64}
          value={length}
          onChange={(e) => setLength(parseInt(e.target.value))}
          className="w-full"
        />
      </div>

      <div className="flex flex-wrap gap-4">
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={uppercase}
            onChange={(e) => setUppercase(e.target.checked)}
          />
          Uppercase (A-Z)
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={lowercase}
            onChange={(e) => setLowercase(e.target.checked)}
          />
          Lowercase (a-z)
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={numbers}
            onChange={(e) => setNumbers(e.target.checked)}
          />
          Numbers (0-9)
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={symbols}
            onChange={(e) => setSymbols(e.target.checked)}
          />
          Symbols (!@#$...)
        </label>
      </div>

      {noTypeSelected && (
        <p className="text-sm text-red-500">
          Select at least one character type
        </p>
      )}

      <Button
        type="button"
        onClick={handleGenerate}
        disabled={noTypeSelected}
        variant="outline"
        className="w-full max-md:h-11"
      >
        Generate Password
      </Button>

      {generated && (
        <div className="space-y-2">
          <Input
            readOnly
            aria-label="Generated password"
            value={generated}
            className="font-mono text-sm"
          />
          <div className="flex gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="max-md:h-11"
              onClick={handleCopy}
            >
              {copied ? "Copied!" : "Copy"}
            </Button>
            <Button
              type="button"
              size="sm"
              className="max-md:h-11"
              onClick={handleUse}
            >
              Use This Password
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
