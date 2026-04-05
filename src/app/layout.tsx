import './globals.css';
import Guard from '../components/Guard';

export const metadata = {
  title: 'PhantomLink | Secure',
  description: 'Zero-Knowledge Private Messenger',
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body className="antialiased min-h-screen bg-zinc-950 text-slate-50">
        <Guard>
          {children}
        </Guard>
      </body>
    </html>
  );
}
