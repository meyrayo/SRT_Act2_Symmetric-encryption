## ACTIVIDAD 2 - SYMMETRIC ENCRYPTION

Actividad realizada por Sergio Almodóvar González y María Belén Muñoz Ortiz

El archivo act2.java contiene la actividad, para su ejecución basta con ejecutar el main del archivo, se abrirá en terminal las opciones disponibles sobre un fichero:
* 1 Cifrar
* 2 Descifrar
* 3 Salir

Una vez seleccionada la opción te pedirá en caso de cifrado, el archivo a cifrar, el algoritmo de cifrado a usar, y después la frase de paso dos veces.
En cambio para el descifrado te pedirá el archivo y después la frase de paso.

Para poder cifrar/descifrar un fichero, este debe estar contenido en la raíz del proyecto para su selección, cuando se pida el fichero este se debe escribir
tal cual junto con la extensión, por ejemplo, srt.pdf

En caso de:
* Seleccionar una opción o un algoritmo incorrecto (número incorrecto), se indica y se vuelve a mostrar el menú principal.
* Introducir una frase de paso diferente a la introducida por primera vez a la hora de cifrar un fichero se indica y se vuelve a pedir dos veces la frase de paso.
* Introducir una frase de paso incorrecta al descifrar, se muestra el mensaje "Frase de paso incorrecta" y no se genera el fichero descifrado.
* Intentar descifrar un fichero que no ha sido cifrado con esta práctica, se muestra el mensaje "Cabecera no válida".
* Introducir el nombre de fichero incorrecto, en caso de introducir un fichero incorrecto o con un nombre no válido (es necesario que se escriba la extensión de
  tipo de archivo), salta un error y vuelve al menú inicial.
