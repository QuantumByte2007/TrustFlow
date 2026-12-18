import Alert from "@cloudscape-design/components/alert";
import Box from "@cloudscape-design/components/box";
import Button from "@cloudscape-design/components/button";
import Container from "@cloudscape-design/components/container";
import Form from "@cloudscape-design/components/form";
import FormField from "@cloudscape-design/components/form-field";
import Header from "@cloudscape-design/components/header";
import Input from "@cloudscape-design/components/input";
import SpaceBetween from "@cloudscape-design/components/space-between";
import { useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { errorText, useAuth } from "../app/context";

export default function Login() {
  const auth = useAuth();
  const nav = useNavigate();
  const loc = useLocation();
  const [member, setMember] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const back = (loc.state as { from?: string } | null)?.from ?? "/validation/campaigns";

  if (!auth.enabled) {
    return (
      <Box margin={{ top: "xxl" }}>
        <Alert type="info" header="Sign-in is not switched on">
          This server shows the exposure views only. Validation sessions need <code>trustflow serve</code> with
          <code> --team --users --state --key --sandbox</code>.
        </Alert>
      </Box>
    );
  }

  const submit = async () => {
    setBusy(true);
    setError("");
    try {
      await auth.login(member.trim(), password);
      nav(back, { replace: true });
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
      setPassword("");
    }
  };

  return (
    <Box margin={{ top: "xxxl" }} padding={{ horizontal: "l" }}>
      <div style={{ maxWidth: 440, margin: "0 auto" }}>
        <form onSubmit={(e) => { e.preventDefault(); submit(); }}>
          <Form actions={<Button variant="primary" loading={busy} formAction="submit">Sign in</Button>}>
            <Container header={<Header variant="h1" description="Validators request campaigns and run sessions; approvers approve them.">Sign in to TrustFlow</Header>}>
              <SpaceBetween size="m">
                {error && <Alert type="error">{error}</Alert>}
                <FormField label="Member id" description="Your id in the project's team.yaml">
                  <Input value={member} onChange={(e) => setMember(e.detail.value)} autoFocus autoComplete="username" />
                </FormField>
                <FormField label="Password">
                  <Input value={password} onChange={(e) => setPassword(e.detail.value)} type="password" autoComplete="current-password" />
                </FormField>
              </SpaceBetween>
            </Container>
          </Form>
        </form>
      </div>
    </Box>
  );
}
