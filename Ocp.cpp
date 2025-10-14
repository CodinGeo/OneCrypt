#include <iostream>
#include <fstream>
#include <unistd.h>
#define CRYPTOPP_ENABLE_NAMESPACE_WEAK 1
#include "Otools.h"
int main(int argc, char *argv[]){
    char opt;
    // Read local and remote working directories
    std::string localWD = "", remoteWD = "", initFile = "", destFile = "";
    while((opt = getopt(argc, argv, "l:r:"))!=-1){
        switch(opt){
            case 'l':
                localWD = optarg;
            break;
            case 'r':
                remoteWD = optarg;
            break;
            default:
                std::cout << "Unknown flag\n";
                return 1;
            break;
        }
    }
    // Set initial and final file directory
    initFile = argv[argc-2];
    destFile = argv[argc-1];
    char initLocation, destLocation;
    if(initFile[0]=='r' && initFile[1]==':'){
        initLocation = 'r';
    }
    else{
        initLocation = 'l';
    }
    if(destFile[0]=='r' && destFile[1]==':'){
        destLocation = 'r';
    }
    else{
        destLocation = 'l';
    }
    // Shorten paths by l: or r: prefix
    int colonPos = GetLastCharPos(initFile, ':');
    initFile = initFile.substr(colonPos+1, initFile.size()-colonPos);
    colonPos = GetLastCharPos(destFile, ':');
    destFile = destFile.substr(colonPos+1, destFile.size()-colonPos);

    // Add file name to path if picked directory
    if(destFile[destFile.size()-1]=='/'){
        int fileNameStart = std::max(GetLastCharPos(initFile, '/'), GetLastCharPos(initFile, '_'));
        destFile += initFile.substr(fileNameStart+1, initFile.size()-fileNameStart-1);
    }
    // Create key vault if not already present
    if(!FileExists("/home/geo/Projects/OneCrypt/keys.txt")){
        if(CreateVault()){
            return 1;
        }
    }
    // If file is being sent from local to remote
    if(initLocation=='l' && destLocation=='r'){
        std::string initPath = GetPath(localWD, initFile), destPath = GetPath(remoteWD, destFile);
        std::ifstream idStream(std::string(getenv("HOME"))+"/Projects/OneCrypt/nextId.txt");
        int id;
        idStream >> id;
        std::cout<<"Path "<<initPath<<"\n";
        std::string plaintext = ReadLocalFile(initPath);
        std::string ciphertext;
        ciphertext = CryptText(plaintext);
        destPath = AddFileId(destPath, id);
        std::ofstream idOfStream(std::string(getenv("HOME"))+"/Projects/OneCrypt/nextId.txt");
        idOfStream << id+1;
        WriteRemoteFile(destPath, ciphertext);
    }
    // If file is being sent from remote to local
    else if(initLocation=='r' && destLocation=='l'){
        std::string initPath = GetPath(remoteWD, initFile), destPath = GetPath(localWD, destFile);
        std::string ciphertext = ReadRemoteFile(initPath);
        int id = GetFileId(initPath);
        std::string salt, password;
        std::pair<std::string, std::string> credentialPair = ManageVault("", id);
        salt = credentialPair.first;
        password = credentialPair.second;
        CryptoPP::byte *passwordC, *saltC;
        if(password==""){
            password = getpass("Provide file password: ");
            
        }
        passwordC = StringToByte(password);
        saltC = StringToByte(salt);
        std::string plaintext = DCryptText(ciphertext, passwordC, password.size(), saltC, DEFAULT_CREDENTIALS_SIZE);
        delete[] saltC;
        delete[] passwordC;
        WriteLocalFile(destPath, plaintext);
    }
    // If file is being sent from remote to remote
    else if(destLocation=='r' && initLocation=='r'){
        std::string initPath = GetPath(remoteWD, initFile), destPath = GetPath(remoteWD, destFile);
        std::string ciphertext = ReadRemoteFile(initPath);
        int id = GetFileId(initPath);
        destPath = AddFileId(destPath, id);
        WriteRemoteFile(destPath, ciphertext);
    }
    return 0;
}