package srt;

import java.util.Scanner;

import java.io.FileInputStream;
import java.io.FileOutputStream;

import java.security.SecureRandom;

import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.CipherOutputStream;

public class act2 {

    static final int ITERACIONES = 1024;

    /**
     * Genera un salt aleatorio de 8 bytes.
     * @return salt
     */
    public static byte[] generarSalt() {
        byte[] salt = new byte[8];
        new SecureRandom().nextBytes(salt);
        return salt;
    }

    /**
     * Convierte la frase de paso en una clave de sesion con PBEKeySpec y
     * SecretKeyFactory.
     * 
     * @param algoritmo algoritmo PBE (p. ej. "PBEWithMD5AndDES")
     * @param frase     frase de paso secreta
     * @return la clave de sesion generada
     * @throws Exception si el algoritmo no existe o la frase no es válida
     */
    public static SecretKey generarClave(String algoritmo, char[] frase) throws Exception {
        PBEKeySpec keySpec = new PBEKeySpec(frase);
        SecretKeyFactory kf = SecretKeyFactory.getInstance(algoritmo);
        return kf.generateSecret(keySpec);
    }

    /**
     * Junta el Salt y las iteraciones para el Header
     * 
     * @param salt el salt aleatorio
     * @return Parametros PBE para el Header
     */
    public static PBEParameterSpec generarParametros(byte[] salt) {
        return new PBEParameterSpec(salt, ITERACIONES);
    }

    // CIFRAR
    /**
     * Cifra un fichero de entrada y lo guarda en un fichero de salida, usando PBE
     * con la frase de paso y el algoritmo especificado.
     * 
     * @param entrada   nombre del fichero de entrada
     * @param salida    nombre del fichero de salida
     * @param frase     frase de paso
     * @param algoritmo algoritmo PBE a usar
     * @throws Exception Si falla
     */
    public static void cifrar(String entrada, String salida, char[] frase, String algoritmo) throws Exception {
        byte[] salt = generarSalt();
        SecretKey clave = generarClave(algoritmo, frase);

        Cipher cipher = Cipher.getInstance(algoritmo);
        cipher.init(Cipher.ENCRYPT_MODE, clave, generarParametros(salt));

        FileInputStream fileIn = new FileInputStream(entrada);
        FileOutputStream fileOut = new FileOutputStream(salida);

        // Crear la cabecera con el salt y las iteraciones
        Header cabecera = new Header(Options.OP_SYMMETRIC_CIPHER, algoritmo,
                Options.OP_NONE_ALGORITHM, salt);
        cabecera.save(fileOut);

        CipherOutputStream cos = new CipherOutputStream(fileOut, cipher);
        byte[] buffer = new byte[1024];
        int bytesRead;

        while ((bytesRead = fileIn.read(buffer)) != -1) {
            cos.write(buffer, 0, bytesRead);
        }

        cos.close();
        fileIn.close();
    }

    // DESCIFRAR
    /**
     * Descifra un fichero de entrada, usando PBE con la frase de paso y el
     * algoritmo especificado.
     * 
     * @param entrada nombre del fichero de entrada
     * @param salida  nombre del fichero descifrado
     * @param frase   frase de paso
     * @throws Exception Si falla
     */
    public static void descifrar(String entrada, String salida, char[] frase) throws Exception {
        FileInputStream fileIn = new FileInputStream(entrada);

        Header cabecera = new Header();
        if (!cabecera.load(fileIn)) {
            throw new Exception("Error al cargar la cabecera del fichero.");
        }

        String algoritmo = cabecera.getAlgorithm1();
        byte[] salt = cabecera.getData();

        SecretKey clave = generarClave(algoritmo, frase);
        Cipher c = Cipher.getInstance(algoritmo);
        c.init(Cipher.DECRYPT_MODE, clave, generarParametros(salt));

        CipherInputStream cis = new CipherInputStream(fileIn, c);
        FileOutputStream fileOut = new FileOutputStream(salida);
        byte[] buffer = new byte[1024];
        int bytesRead;
        while ((bytesRead = cis.read(buffer)) != -1) {
            fileOut.write(buffer, 0, bytesRead);
        }

        cis.close();
        fileOut.close();
    }

    /**
     * Lee un número del teclado. Si lo escrito no es un número, devuelve -1.
     *
     * @param sc el Scanner del teclado
     * @return el número leído, o -1 si no es válido
     */
    private static int leerNumero(Scanner sc) {
        try {
            return Integer.parseInt(sc.nextLine().trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    public static void main(String[] args) {
        Scanner sc = new Scanner(System.in);

        while (true) {
            System.out.println();
            System.out.println("Selecciona una opción:");
            System.out.println("1. Cifrar fichero");
            System.out.println("2. Descifrar fichero");
            System.out.println("3. Salir");

            int opcion = leerNumero(sc);

            if (opcion == 1) {
                System.out.println("Has elegido cifrar un fichero. Fichero de entrada:");
                String entrada = sc.nextLine();
                String salida = entrada + ".cif";

                System.out.println("Algoritmo de cifrado:");
                for (int i = 1; i < Options.PBEAlgorithms.length; i++) {
                    System.out.println(i + ". " + Options.PBEAlgorithms[i]);
                }
                int numero = leerNumero(sc);
                if (numero < 1 || numero >= Options.PBEAlgorithms.length) {
                    System.out.println("Número de algoritmo inválido.");
                    continue;
                }
                String algt = Options.PBEAlgorithms[numero];

                String frase1, frase2;
                do {
                    System.out.println("Frase de paso:");
                    frase1 = sc.nextLine();
                    System.out.println("Repite la frase de paso:");
                    frase2 = sc.nextLine();
                    if (!frase1.equals(frase2)) {
                        System.out.println("Las frases no coinciden. Inténtalo de nuevo.");
                    }
                } while (!frase1.equals(frase2));

                // Cifrar
                try {
                    cifrar(entrada, salida, frase1.toCharArray(), algt);
                    System.out.println("Fichero cifrado correctamente." + salida);
                } catch (Exception e) {
                    System.out.println("Error al cifrar el fichero: " + e.getMessage());
                }

            } else if (opcion == 2) {
                System.out.println("Has elegido descifrar un fichero.");
                System.out.println("Fichero de entrada:");
                String entrada = sc.nextLine();
                String salida = entrada + ".cla";

                System.out.println("Frase de paso:");
                String frase1 = sc.nextLine();
                // Descifrar
                try {
                    descifrar(entrada, salida, frase1.toCharArray());
                    System.out.println("Fichero descifrado correctamente." + salida);
                } catch (Exception e) {
                    System.out.println("Error al descifrar el fichero: " + e.getMessage());
                }

            } else if (opcion == 3) {
                System.out.println("Saliendo del programa...");
                break;
            } else {
                System.out.println("Opción inválida. Por favor, selecciona una opción válida.");
            }
        }
        sc.close();
    }
}
