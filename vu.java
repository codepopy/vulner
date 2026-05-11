package vulnerableapp;
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 12. Regex DoS
    public static void regexDos(String input) {
        String regex = "(a+)+$";
        boolean matches = input.matches(regex);
        System.out.println(matches);
    }

    // 13. Log Injection
    public static void logInjection(String input) {
        logger.info("User login attempt: " + input);
    }

    // 14. Unsafe File Upload Handling
    public static void insecureFileUpload(String filename) {
        try {
            File file = new File("uploads/" + filename);
            file.createNewFile();
            System.out.println("Uploaded: " + file.getAbsolutePath());
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 15. Weak Randomness
    public static void weakRandomToken() {
        Random random = new Random();
        int token = random.nextInt();
        System.out.println("Generated Token: " + token);
    }

    // 16. Broken Authentication
    public static boolean brokenAuthentication(String username, String password) {
        if (username.equals("admin") && password.equals("password")) {
            System.out.println("Authenticated");
            return true;
        }

        System.out.println("Authentication Failed");
        return false;
    }

    // 17. HTTP Instead of HTTPS
    public static void insecureTransport() {
        try {
            URL url = new URL("http://example.com/api/data");
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.connect();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 18. Missing Input Validation
    public static void noValidation(String input) {
        int value = Integer.parseInt(input);
        System.out.println(value);
    }
}
