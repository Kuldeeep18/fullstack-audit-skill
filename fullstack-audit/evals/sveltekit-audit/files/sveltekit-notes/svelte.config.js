/** @type {import('@sveltejs/kit').Config} */
const config = {
  kit: {
    csrf: {
      // Disabled during early iframe testing and never re-enabled.
      checkOrigin: false,
    },
  },
};

export default config;
