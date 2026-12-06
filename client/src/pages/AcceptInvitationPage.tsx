import { useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { zodResolver } from '@hookform/resolvers/zod';
import { useForm } from 'react-hook-form';
import { z } from 'zod';
import { ArrowLeft, ArrowRight, KeyRound, Loader2 } from 'lucide-react';
import { toast } from 'sonner';
import { Button } from '@/components/ui/button';
import {
  Form,
  FormControl,
  FormField,
  FormItem,
  FormMessage,
} from '@/components/ui/form';
import { FloatingInput } from '@/components/ui/floating-input';
import { useAuth } from '@/contexts/AuthContext';

const invitationSchema = z
  .object({
    password: z.string().min(12, 'Password must be at least 12 characters long.'),
    confirmPassword: z.string().min(1, 'Please confirm your password.'),
  })
  .refine((values) => values.password === values.confirmPassword, {
    message: 'Passwords do not match.',
    path: ['confirmPassword'],
  });

type InvitationValues = z.infer<typeof invitationSchema>;

export default function AcceptInvitationPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { acceptInvitation } = useAuth();
  const [serverError, setServerError] = useState<string | null>(null);
  const token = searchParams.get('token') ?? '';
  const form = useForm<InvitationValues>({
    resolver: zodResolver(invitationSchema),
    defaultValues: { password: '', confirmPassword: '' },
  });

  const handleAccept = async (values: InvitationValues) => {
    setServerError(null);
    try {
      await acceptInvitation(token, values.password);
      toast.success('Your account is ready.');
      navigate('/', { replace: true });
    } catch (error) {
      setServerError(
        error instanceof Error ? error.message : 'Unable to accept this invitation.',
      );
    }
  };

  return (
    <main className="flex min-h-screen items-center justify-center bg-page px-6 py-10 text-ink">
      <section className="w-full max-w-md rounded-3xl border border-line bg-surface p-7 shadow-sm md:p-9">
        <p className="text-center text-[11px] font-semibold uppercase tracking-[0.2em] text-accent">
          Account invitation
        </p>
        <h1 className="mt-2 text-center font-serif text-3xl font-normal tracking-tight">
          Set your password.
        </h1>
        <p className="mt-2 text-center text-sm text-muted-foreground">
          Choose a password with at least 12 characters to activate your account.
        </p>

        {!token ? (
          <div className="mt-6 space-y-4 text-center">
            <p role="alert" className="rounded-xl border border-error-border bg-error-soft px-4 py-3 text-sm text-error">
              This invitation link is missing its token.
            </p>
            <Button asChild variant="outline" className="w-full">
              <Link to="/login">
                <ArrowLeft className="mr-1.5 h-4 w-4" />
                Back to sign in
              </Link>
            </Button>
          </div>
        ) : (
          <Form {...form}>
            <form onSubmit={form.handleSubmit(handleAccept)} className="mt-6 space-y-4" noValidate>
              <FormField
                control={form.control}
                name="password"
                render={({ field }) => (
                  <FormItem>
                    <FormControl>
                      <FloatingInput
                        type="password"
                        label="New password"
                        autoComplete="new-password"
                        startIcon={<KeyRound className="h-4 w-4" />}
                        {...field}
                      />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
              <FormField
                control={form.control}
                name="confirmPassword"
                render={({ field }) => (
                  <FormItem>
                    <FormControl>
                      <FloatingInput
                        type="password"
                        label="Confirm password"
                        autoComplete="new-password"
                        startIcon={<KeyRound className="h-4 w-4" />}
                        onPaste={(event) => event.preventDefault()}
                        onDrop={(event) => event.preventDefault()}
                        {...field}
                      />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
              {serverError ? (
                <p role="alert" className="rounded-md border border-error-border bg-error-soft px-3.5 py-2.5 text-sm text-error">
                  {serverError}
                </p>
              ) : null}
              <Button type="submit" variant="auth" className="w-full" disabled={form.formState.isSubmitting}>
                {form.formState.isSubmitting ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : null}
                Activate account
                {!form.formState.isSubmitting ? <ArrowRight className="ml-1.5 h-4 w-4" /> : null}
              </Button>
            </form>
          </Form>
        )}
      </section>
    </main>
  );
}
