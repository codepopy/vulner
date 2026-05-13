package vulnerableapp;

import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.sql.*;
import java.util.*;
import java.util.logging.Logger;
import javax.naming.*;
import javax.naming.directory.*;
import javax.xml.parsers.*;

import org.w3c.dom.Document;
import org.xml.sax.InputSource;
import java.util.Set;
import java.io.ObjectInputFilter;

public class VulnerableApplication {

    private static final Logger logger = Logger.getLogger("VulnerableLogger");

    // HARDCODED CREDENTIALS
    private static final String DB_USER = "admin";
    private static final String DB_PASSWORD = "SuperSecretPassword123";

    // INSECURE JWT SECRET
    private static final String JWT_SECRET = "secret";

    public static void main(String[] args) throws Exception {

        String userInput = args.length > 0 ? args[0] : "test";

        sqlInjection(userInput);
        commandInjection(userInput);
        pathTraversal(userInput);
        weakCrypto(userInput);
        insecureDeserialization();
        sensitiveLogging(userInput);
        openRedirect(userInput);
        xxeVulnerability();
        unsafeReflection(userInput);
        ssrf(userInput);
        ldapInjection(userInput);
        regexDos(userInput);
        logInjection(userInput);
        insecureFileUpload(userInput);
        brokenAuthentication("admin", "password");
    }

    // 1. SQL Injection
    public static void sqlInjection(String username) {
        try {
            Connection conn = DriverManager.getConnection(
                "jdbc:mysql://localhost:3306/testdb",
                DB_USER,
                DB_PASSWORD
            );

            String query = "SELECT * FROM users WHERE username = ?";
            PreparedStatement stmt = conn.prepareStatement(query);
            stmt.setString(1, username);

            ResultSet rs = stmt.executeQuery();

            while (rs.next()) {
                System.out.println(rs.getString("username"));
            }

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 2. Command Injection
    public static void commandInjection(String input) {
        try {
            Runtime.getRuntime().exec("ping " + input);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 3. Path Traversal
    public static void pathTraversal(String filename) {
        try {
            String baseDir = "/var/data/";
            Path path = Paths.get(baseDir + filename);
            String content = Files.readString(path);
            System.out.println(content);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 4. Weak Crypto (MD5)
    public static void weakCrypto(String password) {
            org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder encoder =
                new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder(12);
            String hashedPassword = encoder.encode(password);
            // Store hashedPassword in the database; never store plaintext or MD5
            System.out.println("Password hashed successfully");
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 5. Insecure Deserialization
    public static void insecureDeserialization() {
        try (FileInputStream fis = new FileInputStream("object.ser");
             ObjectInputStream ois = new ObjectInputStream(fis)) {
            // Define strict allowlist — replace with actual expected type(s)
            ObjectInputFilter filter = ObjectInputFilter.Config.createFilter(
                "com.yourapp.ExpectedClass;!*"
            );
            ois.setObjectInputFilter(filter);
            Object obj = ois.readObject();
            System.out.println(obj);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 6. Sensitive Information Leakage
    public static void sensitiveLogging(String user) {
        System.out.println("DEBUG PASSWORD: " + DB_PASSWORD);
        System.out.println("User input: " + user);
    }

    // 7. Open Redirect
    public static void openRedirect(String url) {
        try {
            System.out.println("Redirecting to: " + url);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 8. XXE
    public static void xxeVulnerability() {
        try {
            String xml = "<?xml version=\"1.0\"?><data>safe content</data>";

            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            // Disable DOCTYPE declarations to prevent XXE
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            // Defense-in-depth: disable external entities
            dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
            dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            dbf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
            dbf.setXIncludeAware(false);
            dbf.setExpandEntityReferences(false);
            DocumentBuilder db = dbf.newDocumentBuilder();

            Document doc = db.parse(new InputSource(new StringReader(xml)));

            System.out.println(doc.getDocumentElement().getTextContent());

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 9. Unsafe Reflection
    private static final Set<String> ALLOWED_CLASSES = Set.of(
        "com.yourapp.PluginA",
        "com.yourapp.PluginB"
        // Add all legitimately expected class names here
    );

    public static void unsafeReflection(String className) {
        try {
            // Validate against allowlist before dynamic class loading
            if (!ALLOWED_CLASSES.contains(className)) {
                throw new IllegalArgumentException("Rejected disallowed class: " + className);
            }
            Class<?> clazz = Class.forName(className);
            // Use getDeclaredConstructor().newInstance() instead of deprecated newInstance()
            Object obj = clazz.getDeclaredConstructor().newInstance();
            System.out.println(obj);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 10. SSRF
    public static void ssrf(String targetUrl) {
        try {
            URL url = new URL(targetUrl);
            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(url.openStream()));

            String line;
            while ((line = reader.readLine()) != null) {
                System.out.println(line);
            }

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // 11. LDAP Injection
    public static void ldapInjection(String username) {
        try {
            Hashtable<String, String> env = new Hashtable<>();
            env.put(Context.INITIAL_CONTEXT_FACTORY,
                    "com.sun.jndi.ldap.LdapCtxFactory");
            env.put(Context.PROVIDER_URL,
                    "ldap://localhost:389");

            DirContext ctx = new InitialDirContext(env);

            String filter = "(uid=" + escapeLdapFilterValue(username) + ")";

            SearchControls controls = new SearchControls();
            controls.setSearchScope(SearchControls.ONELEVEL_SCOPE);
            controls.setReturningAttributes(new String[]{"uid", "cn"});
            ctx.search("ou=users", filter, controls);

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    /**
     * Escapes special characters in an LDAP search filter value per RFC 4515.
     * Prevents LDAP injection by encoding: NUL, '(', ')', '*', '\'.
     */
    private static String escapeLdapFilterValue(String value) {
        if (value == null) return "";
        StringBuilder sb = new StringBuilder(value.length() * 2);
        for (char c : value.toCharArray()) {
            switch (c) {
                case '\0': sb.append("\\00"); break;
                case '(':  sb.append("\\28"); break;
                case ')':  sb.append("\\29"); break;
                case '*':  sb.append("\\2a"); break;
                case '\\': sb.append("\\5c"); break;
                default:   sb.append(c);      break;
            }
        }
        return sb.toString();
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
            URL url = new URL("https://example.com/api/data");
            javax.net.ssl.HttpsURLConnection conn = (javax.net.ssl.HttpsURLConnection) url.openConnection();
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
