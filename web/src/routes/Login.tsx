import { FlaskConical, LogIn } from "lucide-react";

import { ErrorNote, Frame, Heading } from "@/components/Frame";
import { Button } from "@/components/ui/button";
import { loginUrl, signInError } from "@/lib/api";
import { useDevSignIn } from "@/lib/queries";

/** Never goes to the provider by itself, so a broken one can't make a loop. */
export function Login() {
  const dev = useDevSignIn();
  return (
    <Frame>
      <Heading title="Ironleaf">Share secrets that destroy themselves.</Heading>
      <div className="space-y-2.5">
        <ErrorNote error={dev.error ?? signInError} />
        <Button asChild size="lg" className="w-full">
          <a href={loginUrl()}>
            <LogIn /> Sign in
          </a>
        </Button>
        {import.meta.env.DEV && (
          <Button variant="outline" size="lg" className="w-full" disabled={dev.isPending} onClick={() => dev.mutate()}>
            <FlaskConical /> Dev sign-in
          </Button>
        )}
      </div>
    </Frame>
  );
}
