"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { AuthShell } from "@/components/auth-shell";
import { Button } from "@/components/button";
import { Card } from "@/components/card";
import { ErrorAlert } from "@/components/error-alert";
import { Field } from "@/components/field";
import { Icon } from "@/components/icon";
import { Spinner } from "@/components/spinner";
import { api, errMessage } from "@/lib/api";
import { useMe } from "@/hooks/use-me";
import { useRequireAuth } from "@/hooks/use-require-auth";

/**
 * Email verification for the signed-in identity. Reached from the register
 * flow (a code was just sent) and from the portal banner (send one first).
 * Until the address is verified the identity cannot be linked to tenant
 * accounts or mint workspace tokens.
 */
export default function VerifyEmailPage() {
  const router = useRouter();
  const queryClient = useQueryClient();
  const { authed } = useRequireAuth();
  const { data: me } = useMe(authed);
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  if (!authed || !me) {
    return (
      <div className="grid min-h-dvh place-items-center">
        <Spinner className="size-7 text-ah-accent" />
      </div>
    );
  }
  const email = me.email;

  if (me.email_verified) {
    return (
      <AuthShell>
        <Card className="p-8 text-center">
          <div className="mx-auto mb-5 grid size-16 place-items-center rounded-full bg-[#22C55E]/15">
            <Icon name="check-circle" className="size-9 text-[#7CE49F]" />
          </div>
          <h1 className="text-2xl font-extrabold tracking-tight">
            Email verified
          </h1>
          <p className="mx-auto mt-2 max-w-xs text-sm text-white/55">
            {email} is already verified. You can keep using your workspaces.
          </p>
          <Button
            className="mt-7 w-full py-3 text-[15px]"
            onClick={() => router.replace("/workspaces")}
          >
            Go to workspaces
          </Button>
        </Card>
      </AuthShell>
    );
  }

  async function sendCode() {
    setError(null);
    setNotice(null);
    setSending(true);
    try {
      await api.sendEmailCode({ email, purpose: "register" });
      setNotice(`We sent a new code to ${email}.`);
    } catch (err) {
      setError(errMessage(err, "We couldn't send the verification code."));
    } finally {
      setSending(false);
    }
  }

  async function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!code.trim()) {
      setError("Enter the 6-digit code from your email.");
      return;
    }
    setError(null);
    setNotice(null);
    setSubmitting(true);
    try {
      await api.verifyEmail({ email, code: code.trim() });
      await queryClient.invalidateQueries({ queryKey: ["me"] });
      router.replace("/workspaces");
    } catch (err) {
      setError(errMessage(err, "We couldn't verify that code."));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <AuthShell>
      <Card className="p-6 sm:p-8">
        <h1 className="text-2xl font-extrabold tracking-tight">
          Verify your email
        </h1>
        <p className="mt-1.5 text-sm text-white/55">
          We sent a 6-digit code to{" "}
          <span className="font-semibold text-white/80">{email}</span>. Enter
          it below to finish setting up your Company ID.
        </p>

        <form className="mt-7 space-y-4" onSubmit={onSubmit} noValidate>
          <Field
            label="Verification code"
            name="code"
            type="text"
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            placeholder="6-digit code"
            className="[&_input]:text-center [&_input]:font-bold [&_input]:tracking-[0.35em]"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            disabled={submitting}
          />

          {notice && (
            <div className="flex items-center gap-2 rounded-lg border border-[#22C55E]/25 bg-[#22C55E]/10 px-3.5 py-2.5 text-[13px] text-[#7CE49F]">
              <Icon name="check-circle" className="size-4 flex-none" />
              {notice}
            </div>
          )}
          {error && <ErrorAlert>{error}</ErrorAlert>}

          <Button
            type="submit"
            className="w-full py-3 text-[15px]"
            loading={submitting}
          >
            Verify email
          </Button>
          <Button
            type="button"
            variant="secondary"
            className="w-full"
            loading={sending}
            onClick={sendCode}
          >
            Send a new code
          </Button>
        </form>

        <p className="mt-6 text-center text-sm text-white/55">
          <Link
            href="/workspaces"
            className="font-semibold text-ah-accent hover:text-[#7CD4D4]"
          >
            Skip for now
          </Link>
        </p>
      </Card>
    </AuthShell>
  );
}
