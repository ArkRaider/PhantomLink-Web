import { redirect } from 'next/navigation';

export default function Home() {
  // Directly reroute successful auth triggers to the chat domain.
  redirect('/chat');
}
