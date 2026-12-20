import { Frame, Heading } from "@/components/Frame";
import { SignIn } from "@/components/SignIn";

export function Login() {
  return (
    <Frame>
      <Heading title="Ironleaf">Share secrets that destroy themselves.</Heading>
      <SignIn />
    </Frame>
  );
}
