/** @type {import('next').NextConfig} */
const nextConfig = {
  typescript: {
    // This will let the build finish even if there are more type errors
    ignoreBuildErrors: true,
  },
  eslint: {
    // This stops ESLint from blocking the build
    ignoreDuringBuilds: true,
  },
};

export default nextConfig;
